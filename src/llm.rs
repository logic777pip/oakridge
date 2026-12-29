use serde_json::{json, Value};
use std::time::Duration;

use crate::config::LlmConfig;

fn agent(timeout_s: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_s.max(5)))
        .build()
}

fn base_url(base: &str) -> String {
    let mut b = base.trim().trim_end_matches('/').to_string();
    if b.is_empty() {
        b = "http://127.0.0.1:8080/v1".into();
    }
    b
}

/// GET {base}/models —— 只应在用户点"刷新模型"时调用，不在后台轮询（省 token / 省请求）。
pub fn list_models(cfg: &LlmConfig) -> Result<Vec<String>, String> {
    let url = format!("{}/models", base_url(&cfg.base_url));
    let mut req = agent(cfg.timeout_seconds).get(&url);
    if !cfg.api_key.is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", cfg.api_key));
    }
    match req.call() {
        Ok(resp) => {
            let text = resp.into_string().map_err(|e| e.to_string())?;
            let v: Value = serde_json::from_str(&text).map_err(|e| format!("响应不是合法 JSON：{}", e))?;
            let mut out = Vec::new();
            if let Some(arr) = v.get("data").and_then(|d| d.as_array()) {
                for item in arr {
                    if let Some(id) = item.get("id").and_then(|i| i.as_str()) {
                        out.push(id.to_string());
                    }
                }
            }
            out.sort();
            Ok(out)
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {}：{}", code, body.chars().take(300).collect::<String>()))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// OpenAI 兼容 /chat/completions。无状态单轮：每次只发 system+user，不累积历史 —— 这是 oaakridge
/// 控制 token 消耗的核心手段。
pub fn chat(cfg: &LlmConfig, system: &str, user: &str) -> Result<String, String> {
    if cfg.model.trim().is_empty() {
        return Err("模型未配置（先填写 model）".into());
    }
    let url = format!("{}/chat/completions", base_url(&cfg.base_url));
    let body = json!({
        "model": cfg.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": cfg.temperature,
        "max_tokens": cfg.max_tokens,
        "stream": false,
    });
    let mut req = agent(cfg.timeout_seconds)
        .post(&url)
        .set("Content-Type", "application/json");
    if !cfg.api_key.is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", cfg.api_key));
    }
    let text = match req.send_string(&body.to_string()) {
        Ok(resp) => resp.into_string().map_err(|e| e.to_string())?,
        Err(ureq::Error::Status(code, resp)) => {
            let b = resp.into_string().unwrap_or_default();
            return Err(format!("HTTP {}：{}", code, b.chars().take(300).collect::<String>()));
        }
        Err(e) => return Err(e.to_string()),
    };
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("响应不是合法 JSON：{}", e))?;
    let content = v
        .pointer("/choices/0/message/content")
        .and_then(|c| c.as_str())
        .ok_or_else(|| "响应里没有 choices[0].message.content".to_string())?;
    if content.trim().is_empty() {
        return Err("模型返回了空内容".into());
    }
    Ok(content.to_string())
}

/// 从模型输出里提取 JSON（容忍 ```json 围栏与前后解释文字）。
pub fn extract_json(text: &str) -> Option<Value> {
    let t = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(t) {
        return Some(v);
    }
    let start = t.find('{')?;
    let end = t.rfind('}')?;
    if end <= start {
        return None;
    }
    serde_json::from_str::<Value>(&t[start..=end]).ok()
}

/// 截断中间、保留首尾：情报/结果过长时只把头尾喂给模型，省 token 又不丢结论。
pub fn truncate_middle(s: &str, max_chars: usize) -> String {
    if max_chars == 0 || s.chars().count() <= max_chars {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let marker = "\n...[截断]...\n";
    let mlen = marker.chars().count();
    if max_chars <= mlen + 4 {
        return chars[..max_chars].iter().collect();
    }
    let head = (max_chars - mlen) * 2 / 3;
    let tail = max_chars - mlen - head;
    let mut out: String = chars[..head].iter().collect();
    out.push_str(marker);
    out.extend(chars[chars.len() - tail..].iter());
    out
}

/// 粗略 token 估算（英文 ~4 字符/token，CJK ~1.5 字符/token）。仅用于界面显示预算，不追求精确。
pub fn estimate_tokens(s: &str) -> usize {
    let mut ascii = 0usize;
    let mut cjk = 0usize;
    for c in s.chars() {
        if c.is_ascii() {
            ascii += 1;
        } else {
            cjk += 1;
        }
    }
    ascii / 4 + cjk * 2 / 3 + 1
}
