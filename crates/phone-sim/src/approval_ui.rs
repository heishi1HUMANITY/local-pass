use anyhow::{ensure, Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};
use uuid::Uuid;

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
) -> Result<SocketAddr> {
    ensure!(
        bind_addr.ip().is_loopback(),
        "Approval UI must bind to a loopback address"
    );
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let host = Arc::<str>::from(local_addr.to_string());
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let csrf = Arc::<str>::from(format!("{:032x}", u128::from_be_bytes(nonce)));

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let q = queue.clone();
                    let host = Arc::clone(&host);
                    let csrf = Arc::clone(&csrf);
                    tokio::spawn(async move {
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
) -> Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let mut headers = Vec::new();
    {
        let mut limited = (&mut reader).take(MAX_HTTP_SECTION as u64);
        loop {
            let start = headers.len();
            ensure!(
                limited.read_until(b'\n', &mut headers).await? != 0,
                "Incomplete HTTP headers"
            );
            ensure!(headers.ends_with(b"\r\n"), "Invalid HTTP header line");
            if headers.len() - start == 2 {
                break;
            }
        }
    }
    let mut lines = std::str::from_utf8(&headers)?.split("\r\n");
    let mut request = lines.next().unwrap_or_default().split_whitespace();
    let method = request.next().context("Missing HTTP method")?;
    let path = request.next().context("Missing HTTP path")?;
    ensure!(
        request.next() == Some("HTTP/1.1") && request.next().is_none(),
        "Invalid HTTP request line"
    );
    let mut fields = HashMap::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').context("Invalid HTTP header")?;
        ensure!(
            fields
                .insert(name.to_ascii_lowercase(), value.trim())
                .is_none(),
            "Duplicate HTTP header"
        );
    }
    let same_site = fields
        .get("sec-fetch-site")
        .is_none_or(|site| *site == "same-origin");
    if fields.get("host").copied() != Some(expected_host) || (method == "POST" && !same_site) {
        return write_http(&mut stream, "403 Forbidden", "text/plain", b"Forbidden").await;
    }
    ensure!(
        !fields.contains_key("transfer-encoding"),
        "Transfer-Encoding is unsupported"
    );
    let body_len = fields
        .get("content-length")
        .map_or(Ok(0), |len| len.parse::<usize>())?;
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
    let body = std::str::from_utf8(&body)?;
    let matches_csrf = |value: Option<&str>| {
        value.is_some_and(|value| bool::from(value.as_bytes().ct_eq(csrf.as_bytes())))
    };

    match (method, path) {
        ("GET", "/") => {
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
        ("GET", "/api/pending") => {
            let pending = queue.list().await;
            let json = serde_json::to_string(&pending)?;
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
) -> Result<()> {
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
    let refresh = if pending.iter().any(|item| !item.accounts.is_empty()) {
        ""
    } else {
        r#"<meta http-equiv="refresh" content="2" />"#
    };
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
            cards.push_str(&format!(
                r#"<div class="card">
  {warning_banner}
  <div class="row"><span class="label">PC:</span> <strong>{pc}</strong></div>
  <div class="row"><span class="label">Origin:</span> <code>{origin}</code></div>
  <div class="row"><span class="label">Top-Level:</span> <code>{top}</code></div>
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
{refresh}
<title>LocalPass Phone Approval Gate</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
  .container {{ max-width: 560px; margin: 0 auto; }}
  h1 {{ font-size: 1.4rem; margin-bottom: 16px; }}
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
<div class="container">
  <h1>LocalPass Phone Approval Gate</h1>
  {cards}
</div>
</body>
</html>"#,
        cards = cards
    )
}
