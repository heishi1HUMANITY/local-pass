use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve,
    Deny,
}

#[derive(Debug, Clone)]
pub struct PendingApprovalInput {
    pub pc_name: String,
    pub origin: String,
    pub top_level_origin: String,
    pub action: String,
    pub username: String,
    pub idn_warning: bool,
    pub raw_host: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingApprovalView {
    pub id: String,
    pub pc_name: String,
    pub origin: String,
    pub top_level_origin: String,
    pub action: String,
    pub username: String,
    pub idn_warning: bool,
    pub raw_host: String,
}

struct PendingEntry {
    view: PendingApprovalView,
    tx: oneshot::Sender<ApprovalDecision>,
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
    ) -> (String, oneshot::Receiver<ApprovalDecision>) {
        let id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        let entry = PendingEntry {
            view: PendingApprovalView {
                id: id.clone(),
                pc_name: input.pc_name,
                origin: input.origin,
                top_level_origin: input.top_level_origin,
                action: input.action,
                username: input.username,
                idn_warning: input.idn_warning,
                raw_host: input.raw_host,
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

    pub async fn decide(&self, id: &str, decision: ApprovalDecision) -> bool {
        let mut guard = self.inner.lock().await;
        if let Some(pos) = guard.iter().position(|e| e.view.id == id) {
            if let Some(entry) = guard.remove(pos) {
                let _ = entry.tx.send(decision);
                return true;
            }
        }
        false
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
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let q = queue.clone();
                    tokio::spawn(async move {
                        let _ = handle_http_conn(stream, q).await;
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

async fn handle_http_conn(mut stream: TcpStream, queue: ApprovalQueue) -> Result<()> {
    let mut buf = vec![0u8; 16384];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let body = req_str.split("\r\n\r\n").nth(1).unwrap_or("");

    match (method, path) {
        ("GET", "/") => {
            let pending = queue.list().await;
            let html = render_html(&pending);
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
            let _ = queue.decide(id, decision).await;
            let resp = "HTTP/1.1 303 See Other\r\nLocation: /\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp.as_bytes()).await?;
        }
        ("POST", "/api/decide") => {
            #[derive(Deserialize)]
            struct ApiDecision {
                id: String,
                decision: ApprovalDecision,
            }
            if let Ok(req) = serde_json::from_str::<ApiDecision>(body) {
                let resolved = queue.decide(&req.id, req.decision).await;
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
            let k = url_decode(kv.next()?);
            let v = url_decode(kv.next().unwrap_or(""));
            Some((k, v))
        })
        .collect()
}

fn url_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(val as char);
                    i += 3;
                } else {
                    out.push('%');
                    i += 1;
                }
            }
            c => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn render_html(pending: &[PendingApprovalView]) -> String {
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
            cards.push_str(&format!(
                r#"<div class="card">
  {warning_banner}
  <div class="row"><span class="label">PC:</span> <strong>{pc}</strong></div>
  <div class="row"><span class="label">Origin:</span> <code>{origin}</code></div>
  <div class="row"><span class="label">Top-Level:</span> <code>{top}</code></div>
  <div class="row"><span class="label">Action:</span> <span>{action}</span></div>
  <div class="row"><span class="label">Account:</span> <strong>{user}</strong></div>
  <form method="POST" action="/decision" class="actions">
    <input type="hidden" name="id" value="{id}" />
    <button type="submit" name="action" value="approve" class="btn approve">Approve</button>
    <button type="submit" name="action" value="deny" class="btn deny">Deny</button>
  </form>
</div>"#,
                warning_banner = warning_banner,
                pc = html_escape(&item.pc_name),
                origin = html_escape(&item.origin),
                top = html_escape(&item.top_level_origin),
                action = html_escape(&item.action),
                user = html_escape(&item.username),
                id = html_escape(&item.id),
            ));
        }
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="refresh" content="2" />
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
