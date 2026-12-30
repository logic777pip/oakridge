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

/// 一次对话的返回：正文 + token 用量（用量取服务端 usage；未提供时按字符估算）。
pub struct ChatReply {
    pub content: String,
    pub tokens: usize,
}

/// OpenAI 兼容 /chat/completions。无状态单轮：每次只发 system+user，不累积历史 —— 这是 oakridge
/// 控制 token 消耗的核心手段。
pub fn chat_with_usage(cfg: &LlmConfig, system: &str, user: &str) -> Result<ChatReply, String> {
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
    parse_chat_response(&text, system, user)
}

/// 解析 /chat/completions 响应：正文 + token 用量（usage.total_tokens 缺失时按字符估算）。
pub fn parse_chat_response(text: &str, system: &str, user: &str) -> Result<ChatReply, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("响应不是合法 JSON：{}", e))?;
    let content = v
        .pointer("/choices/0/message/content")
        .and_then(|c| c.as_str())
        .ok_or_else(|| "响应里没有 choices[0].message.content".to_string())?;
    if content.trim().is_empty() {
        return Err("模型返回了空内容".into());
    }
    let tokens = v
        .pointer("/usage/total_tokens")
        .and_then(|t| t.as_u64())
        .map(|t| t as usize)
        .unwrap_or_else(|| {
            estimate_tokens(system) + estimate_tokens(user) + estimate_tokens(content)
        });
    Ok(ChatReply { content: content.to_string(), tokens })
}

pub fn chat(cfg: &LlmConfig, system: &str, user: &str) -> Result<String, String> {
    chat_with_usage(cfg, system, user).map(|r| r.content)
}

/// 调 LLM 并解析 JSON；第一次输出不是合法 JSON 时，用修复提示再请求一次（只改格式、不许新增事实）。
/// 返回 (解析结果, 两次合计消耗的 token)。模型输出非 JSON 时直接放弃循环/分析的代价太大，
/// 一次廉价修复重试比“停下来让操作员重来”更省 token。
pub fn chat_json_with_repair<T, F>(
    cfg: &LlmConfig,
    system: &str,
    user: &str,
    repair_system: &str,
    parse: F,
) -> Result<(T, usize), String>
where
    F: Fn(&Value) -> Result<T, String>,
{
    let r1 = chat_with_usage(cfg, system, user)?;
    let mut used = r1.tokens;
    if let Some(v) = extract_json(&r1.content) {
        match parse(&v) {
            Ok(t) => return Ok((t, used)),
            Err(_) => { /* 字段不匹配也走修复重试 */ }
        }
    }
    let repair_user = format!(
        "下面文本不是符合 schema 的合法 JSON。只输出改写后的单个 JSON 对象，不要解释、不要 markdown、不要新增输入里没有的事实或编号：\n{}",
        truncate_middle(&r1.content, 1200)
    );
    let r2 = chat_with_usage(cfg, repair_system, &repair_user)?;
    used += r2.tokens;
    let v = extract_json(&r2.content).ok_or_else(|| "模型两次输出都不是合法 JSON".to_string())?;
    let parsed = parse(&v)?;
    Ok((parsed, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uses_server_usage_when_present() {
        let body = r#"{"choices":[{"message":{"role":"assistant","content":"{\"assessment\":\"ok\"}"}}],"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150}}"#;
        let r = parse_chat_response(body, "sys", "user").unwrap();
        assert_eq!(r.tokens, 150);
        assert!(r.content.contains("assessment"));
    }

    #[test]
    fn parse_falls_back_to_estimate_without_usage() {
        let body = r#"{"choices":[{"message":{"content":"hello"}}]}"#;
        let r = parse_chat_response(body, "sys", "some longer user prompt").unwrap();
        assert!(r.tokens > 0);
        assert!(r.tokens < 50);
    }

    #[test]
    fn parse_rejects_empty_or_missing_choices() {
        assert!(parse_chat_response(r#"{"choices":[]}"#, "s", "u").is_err());
        assert!(parse_chat_response(r#"{"choices":[{"message":{"content":"  "}}]}"#, "s", "u").is_err());
        assert!(parse_chat_response("not json", "s", "u").is_err());
    }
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
