use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response, Server};

use crate::audit::AuditLog;
use crate::config::AgentEndpoint;
use crate::plan::{AgentKind, PlanTask};
use crate::scope::hmac_sha256;
use crate::util::{now_iso, now_unix, random_hex};

#[derive(Default)]
pub struct SharedState {
    pub signed_scope: Option<Value>,
    pub scope_engagement: String,
    pub scope_issued_at: String,
    pub red_tasks: Vec<PlanTask>,
    pub red_results: Vec<Value>,
    pub red_last_poll: Option<String>,
    pub blue_results: Vec<Value>,
    pub mem_results: Vec<Value>,
}

pub type Shared = Arc<Mutex<SharedState>>;

pub fn new_shared() -> Shared {
    Arc::new(Mutex::new(SharedState::default()))
}

// ------------------------------------------------------------------ 信封加解密（与 bluebox taskhub 同口径）

fn master_key(token: &str) -> Vec<u8> {
    if let Ok(k) = hex::decode(token.trim()) {
        if k.len() >= 32 {
            return k;
        }
    }
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().to_vec()
}

/// 派生两把子密钥：enc = HMAC(master,"bluebox-task-enc")，mac = HMAC(master,"bluebox-task-mac")。
pub fn derive_keys(token: &str) -> (Vec<u8>, Vec<u8>) {
    let m = master_key(token);
    (hmac_sha256(&m, b"bluebox-task-enc"), hmac_sha256(&m, b"bluebox-task-mac"))
}

/// 非本机（白名单主机）请求的信封：
/// {v, kid, ts, nonce, alg, ct, tag, mac}；mac = HMAC-SHA256(mac_key, canonical(去掉 mac 的信封))。
pub fn seal_envelope(token: &str, plaintext: &str) -> Result<Value, String> {
    let (enc_key, mac_key) = derive_keys(token);
    let cipher = Aes256Gcm::new_from_slice(&enc_key).map_err(|e| e.to_string())?;
    let nonce_bytes = rand::random::<[u8; 12]>();
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .map_err(|e| format!("加密失败：{}", e))?;
    let (body, tag) = ct.split_at(ct.len() - 16);
    let mut env = json!({
        "v": 1,
        "kid": "oakridge-task",
        "ts": now_unix(),
        "nonce": B64.encode(nonce_bytes),
        "alg": "AES-256-GCM+HMAC-SHA256",
        "ct": B64.encode(body),
        "tag": B64.encode(tag),
    });
    let canonical = serde_json::to_string(&env).map_err(|e| e.to_string())?;
    let mac = hex::encode(hmac_sha256(&mac_key, canonical.as_bytes()));
    env["mac"] = json!(mac);
    Ok(env)
}

/// 解开信封（oakridge 自测与对称性校验用）。
pub fn open_envelope(token: &str, env: &Value) -> Result<String, String> {
    let (enc_key, mac_key) = derive_keys(token);
    let mut body = env.clone();
    let obj = body.as_object_mut().ok_or("信封不是对象")?;
    let mac = obj.remove("mac").and_then(|v| v.as_str().map(String::from)).ok_or("信封缺少 mac")?;
    let canonical = serde_json::to_string(&body).map_err(|e| e.to_string())?;
    let expect = hex::encode(hmac_sha256(&mac_key, canonical.as_bytes()));
    if mac != expect {
        return Err("信封 MAC 校验失败".into());
    }
    let ct = B64.decode(env.get("ct").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| e.to_string())?;
    let tag = B64.decode(env.get("tag").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| e.to_string())?;
    let nonce = B64.decode(env.get("nonce").and_then(|v| v.as_str()).unwrap_or("")).map_err(|e| e.to_string())?;
    if nonce.len() != 12 || tag.len() != 16 {
        return Err("nonce/tag 长度非法".into());
    }
    let mut all = ct;
    all.extend_from_slice(&tag);
    let cipher = Aes256Gcm::new_from_slice(&enc_key).map_err(|e| e.to_string())?;
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce), all.as_slice())
        .map_err(|_| "AES-GCM 解密失败".to_string())?;
    String::from_utf8(pt).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------ 本地接口（供 pts-console 拉取授权任务与 scope 签名）

fn json_response(req: Request, code: u16, body: &Value) {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "{}".into());
    let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..]).unwrap();
    let _ = req.respond(Response::from_string(text).with_status_code(code).with_header(header));
}

fn header_value(req: &Request, name: &str) -> String {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
        .unwrap_or_default()
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    for kv in q.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

/// 启动本地 HTTP 服务（默认只绑 127.0.0.1）。返回实际监听端口。
pub fn start_local_server(shared: Shared, host: String, port: u16, token: String) -> Result<u16, String> {
    let host = if host.trim().is_empty() { "127.0.0.1".to_string() } else { host };
    if !crate::util::is_loopback_host(&host) {
        return Err("oakridge 本地接口只允许绑定回环地址（127.0.0.1 / ::1）".into());
    }
    let server = Server::http((host.as_str(), port)).map_err(|e| format!("本地接口绑定失败：{}", e))?;
    let actual_port = server.server_addr().to_ip().map(|a| a.port()).unwrap_or(port);
    std::thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let method = request.method().clone();
            let url = request.url().to_string();
            let path = url.split('?').next().unwrap_or("").to_string();
            let given = header_value(&request, "X-Oakridge-Token");

            if method == Method::Get && path == "/oakridge/v1/health" {
                json_response(request, 200, &json!({"ok": true, "service": "oakridge", "version": env!("CARGO_PKG_VERSION")}));
                continue;
            }

            if given.is_empty() || given != token {
                json_response(request, 401, &json!({"ok": false, "error": "invalid or missing X-Oakridge-Token"}));
                continue;
            }

            match (method, path.as_str()) {
                (Method::Get, "/oakridge/v1/scope") => {
                    let st = shared.lock().unwrap();
                    match &st.signed_scope {
                        Some(scope) => json_response(
                            request,
                            200,
                            &json!({
                                "ok": true,
                                "scope": scope,
                                "engagement_id": st.scope_engagement,
                                "issued_at": st.scope_issued_at,
                            }),
                        ),
                        None => json_response(request, 404, &json!({"ok": false, "error": "no_signed_scope"})),
                    }
                }
                (Method::Get, "/oakridge/v1/tasks") => {
                    let agent = query_param(&url, "agent").unwrap_or_else(|| "red".into());
                    let mut st = shared.lock().unwrap();
                    if agent == "red" {
                        st.red_last_poll = Some(now_iso());
                        let tasks: Vec<&PlanTask> = st
                            .red_tasks
                            .iter()
                            .filter(|t| matches!(t.status.as_str(), "queued" | "dispatched" | "running"))
                            .collect();
                        json_response(request, 200, &json!({"ok": true, "tasks": tasks}));
                    } else {
                        json_response(request, 200, &json!({"ok": true, "tasks": []}));
                    }
                }
                (Method::Post, p) if p.starts_with("/oakridge/v1/tasks/") && p.ends_with("/result") => {
                    let mut body = String::new();
                    let _ = request.as_reader().read_to_string(&mut body);
                    let id = p
                        .trim_start_matches("/oakridge/v1/tasks/")
                        .trim_end_matches("/result")
                        .to_string();
                    let v: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!({}));
                    let status = v.get("status").and_then(|s| s.as_str()).unwrap_or("done").to_string();
                    let summary = v.get("summary").and_then(|s| s.as_str()).unwrap_or("").to_string();
                    let mut st = shared.lock().unwrap();
                    let mut found = false;
                    for t in st.red_tasks.iter_mut() {
                        if t.id == id {
                            t.status = status.clone();
                            t.result = summary.clone();
                            t.updated_at = now_iso();
                            found = true;
                        }
                    }
                    if found {
                        let rec = json!({"ts": now_iso(), "task_id": id, "status": status, "summary": summary, "raw": v});
                        st.red_results.push(rec);
                        let _ = AuditLog::new().append("red_result", json!({"task_id": id, "status": status}));
                        json_response(request, 200, &json!({"ok": true}));
                    } else {
                        json_response(request, 404, &json!({"ok": false, "error": "unknown task"}));
                    }
                }
                _ => json_response(request, 404, &json!({"ok": false, "error": "not found"})),
            }
        }
    });
    Ok(actual_port)
}

// ------------------------------------------------------------------ 客户端

pub fn http_get_json(url: &str, token: Option<&str>, timeout_s: u64) -> Result<(u16, Value), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_s.max(3)))
        .build();
    let mut req = agent.get(url);
    if let Some(t) = token {
        if !t.is_empty() {
            req = req.set("X-Agent-Token", t);
        }
    }
    match req.call() {
        Ok(resp) => {
            let code = resp.status();
            let text = resp.into_string().map_err(|e| e.to_string())?;
            let v = serde_json::from_str(&text).unwrap_or(Value::String(text));
            Ok((code, v))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            let v = serde_json::from_str(&text).unwrap_or(Value::String(text));
            Ok((code, v))
        }
        Err(e) => Err(e.to_string()),
    }
}

pub fn http_post_json(url: &str, token: Option<&str>, body: &Value, timeout_s: u64) -> Result<(u16, Value), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_s.max(3)))
        .build();
    let mut req = agent.post(url).set("Content-Type", "application/json");
    if let Some(t) = token {
        if !t.is_empty() {
            req = req.set("X-Agent-Token", t);
        }
    }
    match req.send_string(&body.to_string()) {
        Ok(resp) => {
            let code = resp.status();
            let text = resp.into_string().map_err(|e| e.to_string())?;
            let v = serde_json::from_str(&text).unwrap_or(Value::String(text));
            Ok((code, v))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            let v = serde_json::from_str(&text).unwrap_or(Value::String(text));
            Ok((code, v))
        }
        Err(e) => Err(e.to_string()),
    }
}

fn base_of(ep: &AgentEndpoint) -> String {
    ep.base_url.trim().trim_end_matches('/').to_string()
}

/// 健康检查：bluebox / memdebug 的 /api/agent/v1/health 都是公开最小响应（不含敏感信息）。
pub fn agent_health(ep: &AgentEndpoint) -> Result<Value, String> {
    let url = format!("{}/api/agent/v1/health", base_of(ep));
    let (code, v) = http_get_json(&url, None, 5)?;
    if code == 200 {
        Ok(v)
    } else {
        Err(format!("HTTP {}：{}", code, v))
    }
}

/// 需要鉴权的端点：本机走 X-Agent-Token，非本机（白名单主机）走加密信封。
fn signed_post(ep: &AgentEndpoint, path: &str, body: &Value, timeout_s: u64) -> Result<(u16, Value), String> {
    let url = format!("{}{}", base_of(ep), path);
    if ep.needs_envelope() {
        let env = seal_envelope(&ep.token, &body.to_string())?;
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(timeout_s.max(3)))
            .build();
        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .set("X-Agent-Envelope", "1")
            .send_string(&env.to_string());
        match resp {
            Ok(r) => {
                let code = r.status();
                let text = r.into_string().map_err(|e| e.to_string())?;
                Ok((code, serde_json::from_str(&text).unwrap_or(Value::String(text))))
            }
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                Ok((code, serde_json::from_str(&text).unwrap_or(Value::String(text))))
            }
            Err(e) => Err(e.to_string()),
        }
    } else {
        http_post_json(&url, Some(&ep.token), body, timeout_s)
    }
}

/// 下发一条任务到 bluebox 任务接受接口。
pub fn dispatch_bluebox(ep: &AgentEndpoint, task: &PlanTask, scope_ref: &str) -> Result<Value, String> {
    let body = json!({
        "task_id": task.id,
        "kind": task.action,
        "title": task.title,
        "objective": task.objective,
        "targets": task.targets,
        "params": task.params,
        "scope_ref": scope_ref,
        "issued_by": "oakridge",
        "created_at": now_iso(),
    });
    let (code, v) = signed_post(ep, "/api/agent/v1/tasks", &body, 30)?;
    if !(200..300).contains(&code) {
        return Err(format!("bluebox 拒绝（HTTP {}）：{}", code, v));
    }
    Ok(v)
}

/// 下发动态 payload 分析任务到 memdebug（仅本机接口）。
pub fn dispatch_memdebug(ep: &AgentEndpoint, task: &PlanTask, scope_ref: &str) -> Result<Value, String> {
    let mut params = task.params.clone();
    if let Some(o) = params.as_object_mut() {
        if !o.contains_key("payload_path") {
            if let Some(p) = task.targets.first() {
                o.insert("payload_path".into(), json!(p));
            }
        }
    }
    let body = json!({
        "task_id": task.id,
        "kind": task.action,
        "params": params,
        "targets": task.targets,
        "objective": task.objective,
        "scope_ref": scope_ref,
        "issued_by": "oakridge",
        "created_at": now_iso(),
    });
    let (code, v) = signed_post(ep, "/api/agent/v1/dynamic/analyze", &body, 30)?;
    if !(200..300).contains(&code) {
        return Err(format!("memdebug 拒绝（HTTP {}）：{}", code, v));
    }
    Ok(v)
}

pub fn memdebug_task(ep: &AgentEndpoint, task_id: &str) -> Result<Value, String> {
    let url = format!("{}/api/agent/v1/tasks/{}", base_of(ep), task_id);
    let (code, v) = http_get_json(&url, Some(&ep.token), 10)?;
    if code == 200 {
        Ok(v)
    } else {
        Err(format!("HTTP {}：{}", code, v))
    }
}

/// 生成一条新任务 id 用的随机后缀。
pub fn short_id() -> String {
    random_hex(4)
}

pub fn agent_route(agent: AgentKind) -> &'static str {
    match agent {
        AgentKind::Red => "/oakridge/v1/tasks",
        AgentKind::Blue => "/api/agent/v1/tasks",
        AgentKind::Memdebug => "/api/agent/v1/dynamic/analyze",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_tamper() {
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let env = seal_envelope(token, r#"{"task_id":"t1","kind":"status"}"#).unwrap();
        assert_eq!(open_envelope(token, &env).unwrap(), r#"{"task_id":"t1","kind":"status"}"#);
        let mut bad = env.clone();
        bad["ts"] = json!(env["ts"].as_i64().unwrap() + 1);
        assert!(open_envelope(token, &bad).is_err());
        assert!(open_envelope("wrong-token", &env).is_err());
    }

    #[test]
    fn truncate_keeps_head_and_tail() {
        let s = "a".repeat(200);
        let t = crate::llm::truncate_middle(&s, 50);
        assert!(t.chars().count() <= 50);
        assert!(t.contains("截断"));
    }

    /// 跨语言互操作：把信封写到 OAKRIDGE_ENVELOPE_OUT，由 bluebox 的 taskhub.envelope.unseal 解开验证。
    #[test]
    fn dump_envelope_for_interop() {
        let Ok(out) = std::env::var("OAKRIDGE_ENVELOPE_OUT") else { return };
        let token = std::env::var("OAKRIDGE_ENVELOPE_TOKEN").expect("token env");
        let env = seal_envelope(&token, r#"{"task_id":"interop-1","kind":"status","params":{}}"#).unwrap();
        std::fs::write(out, serde_json::to_string(&env).unwrap()).unwrap();
    }

    /// 反向互操作：读取 bluebox 生成的 OAKRIDGE_ENVELOPE_IN 并解密。
    #[test]
    fn open_envelope_from_python() {
        let Ok(input) = std::env::var("OAKRIDGE_ENVELOPE_IN") else { return };
        let token = std::env::var("OAKRIDGE_ENVELOPE_TOKEN").expect("token env");
        let env: Value = serde_json::from_str(&std::fs::read_to_string(input).unwrap()).unwrap();
        let pt = open_envelope(&token, &env).unwrap();
        assert!(pt.contains("from-python"));
    }
}
