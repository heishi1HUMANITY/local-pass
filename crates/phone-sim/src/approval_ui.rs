use localpass_core::ct_eq;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex, Semaphore};
use uuid::Uuid;

use crate::error::PhoneError;

pub const MAX_APPROVAL_UI_CONNECTIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountChoice {
    pub id: String,
    pub username: String,
}

pub struct ApprovalSelection {
    pub decision: ApprovalDecision,
    pub account_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PendingApprovalInput {
    pub pc_name: String,
    pub origin: String,
    pub top_level_origin: String,
    pub action: String,
    pub idn_warning: bool,
    pub raw_host: String,
    pub username: Option<String>,
    pub accounts: Vec<AccountChoice>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingApprovalView {
    pub id: String,
    pub pc_name: String,
    pub origin: String,
    pub top_level_origin: String,
    pub action: String,
    pub idn_warning: bool,
    pub raw_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub accounts: Vec<AccountChoice>,
}

struct PendingEntry {
    view: PendingApprovalView,
    tx: oneshot::Sender<ApprovalSelection>,
}

#[derive(Clone, Default)]
pub struct ApprovalQueue {
    inner: Arc<Mutex<VecDeque<PendingEntry>>>,
}

impl std::fmt::Debug for ApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalQueue").finish_non_exhaustive()
    }
}

impl ApprovalQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn enqueue(
        &self,
        input: PendingApprovalInput,
    ) -> (String, oneshot::Receiver<ApprovalSelection>) {
        let id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        let entry = PendingEntry {
            view: PendingApprovalView {
                id: id.clone(),
                pc_name: input.pc_name,
                origin: input.origin,
                top_level_origin: input.top_level_origin,
                action: input.action,
                idn_warning: input.idn_warning,
                raw_host: input.raw_host,
                username: input.username,
                accounts: input.accounts,
            },
            tx,
        };
        self.inner.lock().await.push_back(entry);
        (id, rx)
    }

    pub async fn list(&self) -> Vec<PendingApprovalView> {
        self.inner
            .lock()
            .await
            .iter()
            .map(|e| e.view.clone())
            .collect()
    }

    pub async fn decide(&self, id: &str, selection: ApprovalSelection) -> bool {
        let mut guard = self.inner.lock().await;
        let Some(pos) = guard.iter().position(|entry| entry.view.id == id) else {
            return false;
        };
        let accounts = &guard[pos].view.accounts;
        if selection.decision == ApprovalDecision::Approve {
            let valid = match selection.account_id.as_ref() {
                Some(id) => accounts.iter().any(|account| account.id == *id),
                None => accounts.is_empty(),
            };
            if !valid {
                return false;
            }
        }
        guard
            .remove(pos)
            .is_some_and(|entry| entry.tx.send(selection).is_ok())
    }

    pub async fn cancel(&self, id: &str) {
        let mut guard = self.inner.lock().await;
        if let Some(pos) = guard.iter().position(|e| e.view.id == id) {
            guard.remove(pos);
        }
    }
}

pub async fn start_approval_ui_server(
    bind_addr: SocketAddr,
    queue: ApprovalQueue,
) -> Result<SocketAddr, PhoneError> {
    if !bind_addr.ip().is_loopback() {
        return Err(PhoneError::ApprovalUi(
            "Approval UI must bind to a loopback address".into(),
        ));
    }
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let host = Arc::<str>::from(local_addr.to_string());
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let csrf = Arc::<str>::from(format!("{:032x}", u128::from_be_bytes(nonce)));
    let permits = Arc::new(Semaphore::new(MAX_APPROVAL_UI_CONNECTIONS));

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let q = queue.clone();
                    let host = Arc::clone(&host);
                    let csrf = Arc::clone(&csrf);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            handle_http_conn(stream, q, &host, &csrf),
                        )
                        .await;
                    });
                }
                Err(err) => {
                    tracing::warn!("approval UI accept error: {}", err);
                    break;
                }
            }
        }
    });

    Ok(local_addr)
}

const MAX_HTTP_SECTION: usize = 16 * 1024;

async fn handle_http_conn(
    mut stream: TcpStream,
    queue: ApprovalQueue,
    expected_host: &str,
    csrf: &str,
) -> Result<(), PhoneError> {
    let mut reader = BufReader::new(&mut stream);
    let mut headers = Vec::new();
    {
        let mut limited = (&mut reader).take(MAX_HTTP_SECTION as u64);
        loop {
            let start = headers.len();
            if limited.read_until(b'\n', &mut headers).await? == 0 {
                return Err(PhoneError::ApprovalUi("Incomplete HTTP headers".into()));
            }
            if !headers.ends_with(b"\r\n") {
                return Err(PhoneError::ApprovalUi("Invalid HTTP header line".into()));
            }
            if headers.len() - start == 2 {
                break;
            }
        }
    }
    let mut lines = std::str::from_utf8(&headers)
        .map_err(|e| PhoneError::ApprovalUi(e.to_string()))?
        .split("\r\n");
    let mut request = lines.next().unwrap_or_default().split_whitespace();
    let method = request
        .next()
        .ok_or_else(|| PhoneError::ApprovalUi("Missing HTTP method".into()))?;
    let path = request
        .next()
        .ok_or_else(|| PhoneError::ApprovalUi("Missing HTTP path".into()))?;
    if request.next() != Some("HTTP/1.1") || request.next().is_some() {
        return Err(PhoneError::ApprovalUi("Invalid HTTP request line".into()));
    }
    let mut fields = HashMap::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| PhoneError::ApprovalUi("Invalid HTTP header".into()))?;
        if fields
            .insert(name.to_ascii_lowercase(), value.trim())
            .is_some()
        {
            return Err(PhoneError::ApprovalUi("Duplicate HTTP header".into()));
        }
    }
    let same_site = fields
        .get("sec-fetch-site")
        .is_none_or(|site| *site == "same-origin");
    if fields.get("host").copied() != Some(expected_host) || (method == "POST" && !same_site) {
        return write_http(&mut stream, "403 Forbidden", "text/plain", b"Forbidden").await;
    }
    if fields.contains_key("transfer-encoding") {
        return Err(PhoneError::ApprovalUi(
            "Transfer-Encoding is unsupported".into(),
        ));
    }
    let body_len = fields.get("content-length").map_or(Ok(0), |len| {
        len.parse::<usize>()
            .map_err(|e| PhoneError::ApprovalUi(e.to_string()))
    })?;
    if body_len > MAX_HTTP_SECTION {
        return write_http(
            &mut stream,
            "413 Payload Too Large",
            "text/plain",
            b"Payload too large",
        )
        .await;
    }
    let mut body = vec![0; body_len];
    reader.read_exact(&mut body).await?;
    let body = std::str::from_utf8(&body).map_err(|e| PhoneError::ApprovalUi(e.to_string()))?;
    let matches_csrf =
        |value: Option<&str>| value.is_some_and(|value| ct_eq(value.as_bytes(), csrf.as_bytes()));

    match (method, path) {
        ("GET", "/" | "/?") => {
            let pending = queue.list().await;
            let html = render_html(&pending, csrf);
            write_http(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            )
            .await?;
        }
        ("GET", "/pending-version") => {
            let ids: Vec<String> = queue.list().await.into_iter().map(|item| item.id).collect();
            let json = serde_json::json!({ "ids": ids }).to_string();
            write_http(&mut stream, "200 OK", "application/json", json.as_bytes()).await?;
        }
        ("GET", "/api/pending") => {
            let pending = queue.list().await;
            let json = serde_json::to_string(&pending)
                .map_err(|e| PhoneError::ApprovalUi(e.to_string()))?;
            write_http(&mut stream, "200 OK", "application/json", json.as_bytes()).await?;
        }
        ("POST", "/decision") => {
            let params = parse_form(body);
            let csrf_value = params
                .iter()
                .find(|(key, _)| key == "csrf")
                .map(|(_, value)| value.as_str());
            if !matches_csrf(csrf_value) {
                return write_http(&mut stream, "403 Forbidden", "text/plain", b"Forbidden").await;
            }
            let id = params
                .iter()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            let action = params
                .iter()
                .find(|(k, _)| k == "action")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            let decision = if action == "approve" {
                ApprovalDecision::Approve
            } else {
                ApprovalDecision::Deny
            };
            let account_id = params
                .iter()
                .find(|(key, _)| key == "account_id")
                .map(|(_, value)| value.clone());
            let _ = queue
                .decide(
                    id,
                    ApprovalSelection {
                        decision,
                        account_id,
                    },
                )
                .await;
            let resp = "HTTP/1.1 303 See Other\r\nLocation: /\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp.as_bytes()).await?;
        }
        ("POST", "/api/decide") => {
            let json_request = fields.get("content-type").is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
            });
            if !json_request || !matches_csrf(fields.get("x-localpass-csrf").copied()) {
                return write_http(&mut stream, "403 Forbidden", "text/plain", b"Forbidden").await;
            }
            #[derive(Deserialize)]
            struct ApiDecision {
                id: String,
                decision: ApprovalDecision,
                account_id: Option<String>,
            }
            if let Ok(req) = serde_json::from_str::<ApiDecision>(body) {
                let resolved = queue
                    .decide(
                        &req.id,
                        ApprovalSelection {
                            decision: req.decision,
                            account_id: req.account_id,
                        },
                    )
                    .await;
                let json = serde_json::json!({ "resolved": resolved }).to_string();
                write_http(&mut stream, "200 OK", "application/json", json.as_bytes()).await?;
            } else {
                write_http(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"invalid json"}"#,
                )
                .await?;
            }
        }
        _ => {
            write_http(&mut stream, "404 Not Found", "text/plain", b"Not Found").await?;
        }
    }
    Ok(())
}

async fn write_http(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<(), PhoneError> {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

fn parse_form(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .filter_map(|pair| {
            let mut kv = pair.splitn(2, '=');
            let k = url_decode(kv.next()?)?;
            let v = url_decode(kv.next().unwrap_or(""))?;
            Some((k, v))
        })
        .collect()
}

fn url_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Some(val) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                {
                    out.push(val);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn render_html(pending: &[PendingApprovalView], csrf: &str) -> String {
    let pending_ids: Vec<&str> = pending.iter().map(|item| item.id.as_str()).collect();
    let pending_ids_json = serde_json::to_string(&pending_ids).unwrap_or_else(|_| "[]".to_string());
    let mut cards = String::new();
    if pending.is_empty() {
        cards.push_str(
            "<p class=\"empty\">No pending fill approvals. Waiting for PC requests...</p>",
        );
    } else {
        for item in pending {
            let warning_banner = if item.idn_warning {
                format!(
                    "<div class=\"warn\"><strong>IDN / PUNYCODE WARNING:</strong> Domain contains Punycode (<code>{}</code>). Verify carefully against lookalike phishing!</div>",
                    html_escape(&item.raw_host)
                )
            } else {
                String::new()
            };
            let mut account_controls = String::new();
            if !item.accounts.is_empty() {
                account_controls.push_str("<fieldset><legend>Select an account</legend>");
                for account in &item.accounts {
                    account_controls.push_str(&format!(
                        r#"<label><input type="radio" name="account_id" value="{}" required />{}</label><br />"#,
                        html_escape(&account.id), html_escape(&account.username),
                    ));
                }
                account_controls.push_str("</fieldset>");
            }
            let username_row = item
                .username
                .as_deref()
                .map(|user| {
                    format!(
                        "<div class=\"row\"><span class=\"label\">Account:</span> <code>{}</code></div>",
                        html_escape(user)
                    )
                })
                .unwrap_or_default();
            cards.push_str(&format!(
                r#"<div class="card">
  {warning_banner}
  <div class="row"><span class="label">PC:</span> <strong>{pc}</strong></div>
  <div class="row"><span class="label">Origin:</span> <code>{origin}</code></div>
  <div class="row"><span class="label">Top-Level:</span> <code>{top}</code></div>
  {username_row}
  <div class="row"><span class="label">Action:</span> <span>{action}</span></div>
  <form method="POST" action="/decision" class="actions">
    <input type="hidden" name="csrf" value="{csrf}" />
    <input type="hidden" name="id" value="{id}" />
    {account_controls}
    <button type="submit" name="action" value="approve" class="btn approve">Approve</button>
    <button type="submit" name="action" value="deny" class="btn deny" formnovalidate>Deny</button>
  </form>
</div>"#,
                warning_banner = warning_banner,
                pc = html_escape(&item.pc_name),
                origin = html_escape(&item.origin),
                top = html_escape(&item.top_level_origin),
                username_row = username_row,
                action = html_escape(&item.action),
                id = html_escape(&item.id),
            ));
        }
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LocalPass Phone Approval Gate</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
  .container {{ max-width: 560px; margin: 0 auto; }}
  h1 {{ font-size: 1.4rem; margin-bottom: 12px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 10px; }}
  .inline-form {{ margin: 0; }}
  .toolbar-btn {{ padding: 8px 14px; border: 1px solid #475569; border-radius: 8px; background: #334155; color: #f8fafc; font-weight: 600; cursor: pointer; font-size: 0.9rem; }}
  .toolbar-btn:hover {{ background: #475569; }}
  .toolbar-btn:focus-visible, .btn:focus-visible {{ outline: 2px solid #38bdf8; outline-offset: 2px; }}
  .status {{ color: #cbd5e1; font-size: 0.9rem; min-height: 1.4em; margin-bottom: 12px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; margin-bottom: 16px; }}
  .warn {{ background: #7f1d1d; border: 1px solid #ef4444; color: #fecaca; padding: 10px 12px; border-radius: 8px; margin-bottom: 12px; }}
  .row {{ margin: 6px 0; word-break: break-all; }}
  .label {{ color: #94a3b8; display: inline-block; width: 90px; }}
  .actions {{ display: flex; gap: 12px; margin-top: 16px; }}
  .btn {{ flex: 1; padding: 10px 16px; border: none; border-radius: 8px; font-weight: 600; cursor: pointer; font-size: 1rem; }}
  .approve {{ background: #16a34a; color: white; }}
  .deny {{ background: #dc2626; color: white; }}
  .empty {{ color: #94a3b8; }}
</style>
</head>
<body>
<main class="container" id="approval-root" data-pending-ids="{pending_ids_attr}">
  <h1>LocalPass Phone Approval Gate</h1>
  <div class="toolbar">
    <form method="GET" action="/" class="inline-form">
      <button type="submit" class="toolbar-btn">Refresh</button>
    </form>
    <button type="button" id="auto-check-toggle" class="toolbar-btn" aria-pressed="false">Pause auto-check</button>
  </div>
  <div id="poll-status" class="status" role="status" aria-live="polite" aria-atomic="true"></div>
  {cards}
</main>
<script>
(() => {{
  const root = document.getElementById("approval-root");
  const toggleBtn = document.getElementById("auto-check-toggle");
  const statusEl = document.getElementById("poll-status");
  if (!root || !toggleBtn || !statusEl) return;

  const parseIds = (raw) => {{
    try {{
      const parsed = JSON.parse(raw || "[]");
      return Array.isArray(parsed) ? parsed.filter((id) => typeof id === "string") : [];
    }} catch (_) {{
      return [];
    }}
  }};

  const initialIds = parseIds(root.dataset.pendingIds);
  const initialKey = JSON.stringify(initialIds);
  let lastAnnouncedKey = initialKey;
  let paused = false;
  let timerId = null;

  const scheduleNext = () => {{
    if (paused) return;
    timerId = window.setTimeout(pollOnce, 2000);
  }};

  const pollOnce = async () => {{
    if (paused) return;
    try {{
      const resp = await fetch("/pending-version", {{
        cache: "no-store",
        headers: {{ Accept: "application/json" }},
      }});
      if (!resp.ok) {{
        scheduleNext();
        return;
      }}
      const data = await resp.json();
      const nextIds = Array.isArray(data && data.ids)
        ? data.ids.filter((id) => typeof id === "string")
        : [];
      const nextKey = JSON.stringify(nextIds);
      if (nextKey !== initialKey) {{
        if (initialIds.length === 0 || nextIds.length === 0) {{
          window.location.reload();
          return;
        }}
        if (nextKey !== lastAnnouncedKey) {{
          lastAnnouncedKey = nextKey;
          statusEl.textContent =
            "Pending approvals updated (" +
            nextIds.length +
            " pending). Activate Refresh to view the latest requests.";
        }}
      }}
    }} catch (_) {{
      // Ignore transient network errors; manual Refresh remains available.
    }}
    scheduleNext();
  }};

  toggleBtn.addEventListener("click", () => {{
    paused = !paused;
    toggleBtn.setAttribute("aria-pressed", paused ? "true" : "false");
    toggleBtn.textContent = paused ? "Resume auto-check" : "Pause auto-check";
    if (paused) {{
      if (timerId !== null) {{
        window.clearTimeout(timerId);
        timerId = null;
      }}
      statusEl.textContent = "Auto-check paused. Use Refresh to check for new requests.";
    }} else {{
      statusEl.textContent = "Auto-check resumed.";
      pollOnce();
    }}
  }});

  scheduleNext();
}})();
</script>
</body>
</html>"#,
        pending_ids_attr = html_escape(&pending_ids_json),
        cards = cards
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pending_view(id: &str, accounts: Vec<AccountChoice>) -> PendingApprovalView {
        PendingApprovalView {
            id: id.to_string(),
            pc_name: "Workstation".to_string(),
            origin: "https://example.com".to_string(),
            top_level_origin: "https://example.com".to_string(),
            action: "login".to_string(),
            idn_warning: false,
            raw_host: "example.com".to_string(),
            username: Some("alice@example.com".to_string()),
            accounts,
        }
    }

    #[test]
    fn render_html_empty_state_has_no_meta_refresh_and_has_refresh_controls() {
        let html = render_html(&[], "test-csrf-token");
        assert!(!html.contains(r#"http-equiv="refresh""#));
        assert!(!html.contains("http-equiv='refresh'"));
        assert!(html.contains(r#"<form method="GET" action="/" class="inline-form">"#));
        assert!(html.contains(">Refresh</button>"));
        assert!(html.contains(r#"id="auto-check-toggle""#));
        assert!(html.contains(r#"aria-live="polite""#));
        assert!(html.contains(r#"data-pending-ids="[]""#));
    }

    #[test]
    fn render_html_pending_states_have_no_meta_refresh_and_embed_pending_ids() {
        let single_account = vec![sample_pending_view("req-single-1", vec![])];
        let single_html = render_html(&single_account, "test-csrf-token");
        assert!(!single_html.contains(r#"http-equiv="refresh""#));
        assert!(single_html.contains(">Refresh</button>"));
        assert!(single_html.contains(r#"id="auto-check-toggle""#));
        assert!(single_html.contains(r#"aria-live="polite""#));
        assert!(single_html.contains(r#"data-pending-ids="[&quot;req-single-1&quot;]""#));

        let multi_account = vec![sample_pending_view(
            "req-multi-2",
            vec![
                AccountChoice {
                    id: "acc-1".to_string(),
                    username: "alice".to_string(),
                },
                AccountChoice {
                    id: "acc-2".to_string(),
                    username: "bob".to_string(),
                },
            ],
        )];
        let multi_html = render_html(&multi_account, "test-csrf-token");
        assert!(!multi_html.contains(r#"http-equiv="refresh""#));
        assert!(multi_html.contains(">Refresh</button>"));
        assert!(multi_html.contains(r#"data-pending-ids="[&quot;req-multi-2&quot;]""#));
    }

    #[tokio::test]
    async fn pending_version_endpoint_returns_current_pending_ids() {
        let queue = ApprovalQueue::new();
        let addr = start_approval_ui_server("127.0.0.1:0".parse().unwrap(), queue.clone())
            .await
            .unwrap();

        let fetch_body = |path: &str| {
            let path = path.to_string();
            async move {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                let req =
                    format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                let full = String::from_utf8_lossy(&buf).to_string();
                let (head, body) = full.split_once("\r\n\r\n").unwrap_or(("", ""));
                (head.to_string(), body.to_string())
            }
        };

        let (head, body) = fetch_body("/pending-version").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(head.contains("Cache-Control: no-store"));
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed, serde_json::json!({ "ids": [] }));

        let (id1, _rx1) = queue
            .enqueue(PendingApprovalInput {
                pc_name: "PC-1".to_string(),
                origin: "https://example.com".to_string(),
                top_level_origin: "https://example.com".to_string(),
                action: "login".to_string(),
                idn_warning: false,
                raw_host: "example.com".to_string(),
                username: Some("alice".to_string()),
                accounts: vec![],
            })
            .await;

        let (head, body) = fetch_body("/pending-version").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed, serde_json::json!({ "ids": [id1] }));

        // Also verify GET /? works for non-JS manual Refresh form submission.
        let (refresh_head, refresh_body) = fetch_body("/?").await;
        assert!(refresh_head.starts_with("HTTP/1.1 200 OK"));
        assert!(!refresh_body.contains(r#"http-equiv="refresh""#));
        assert!(refresh_body.contains("PC-1"));
    }
}
