use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use crate::scope::sha256_hex;
use crate::util::{data_dir, now_iso};

/// 哈希链审计日志：`data/audit.jsonl`，每条记录含 prev_hash + hash。
/// 与 pts-console 的审计链同思路：任一条被改动/删除都能从重算中检出。
pub struct AuditLog {
    pub path: PathBuf,
}

impl AuditLog {
    pub fn new() -> Self {
        Self { path: data_dir().join("audit.jsonl") }
    }

    fn last_hash(&self) -> String {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        for line in text.lines().rev() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                if let Some(h) = v.get("hash").and_then(|h| h.as_str()) {
                    return h.to_string();
                }
            }
        }
        "genesis".to_string()
    }

    pub fn append(&self, event: &str, detail: Value) -> Result<Value, String> {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let prev = self.last_hash();
        let mut rec = json!({
            "ts": now_iso(),
            "actor": std::env::var("USERNAME").unwrap_or_else(|_| "operator".into()),
            "event": event,
            "detail": detail,
            "prev_hash": prev,
        });
        let body = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
        let hash = sha256_hex(body.as_bytes());
        rec["hash"] = json!(hash);
        let line = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        f.write_all(b"\n").map_err(|e| e.to_string())?;
        Ok(rec)
    }

    pub fn read_all(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect()
    }

    /// 重算整条链：返回 (是否完整, 记录条数, 首个问题描述)。
    pub fn verify(&self) -> (bool, usize, String) {
        let recs = self.read_all();
        let mut prev = "genesis".to_string();
        for (i, rec) in recs.iter().enumerate() {
            let stored = rec.get("hash").and_then(|v| v.as_str()).unwrap_or("");
            let rec_prev = rec.get("prev_hash").and_then(|v| v.as_str()).unwrap_or("");
            if rec_prev != prev {
                return (false, recs.len(), format!("第 {} 条 prev_hash 不匹配", i + 1));
            }
            let mut body = rec.clone();
            if let Some(o) = body.as_object_mut() {
                o.remove("hash");
            }
            let expect = sha256_hex(serde_json::to_string(&body).unwrap_or_default().as_bytes());
            if stored != expect {
                return (false, recs.len(), format!("第 {} 条 hash 不匹配（内容被改动）", i + 1));
            }
            prev = stored.to_string();
        }
        (true, recs.len(), String::new())
    }
}
