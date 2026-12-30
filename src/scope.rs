use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// 读取 pts-console 的 HMAC 密钥文件（十六进制串，解码后 >= 32 字节）。
pub fn load_key(path: &str) -> Result<Vec<u8>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("无法读取密钥 {}：{}", path, e))?;
    let key = hex::decode(raw.trim()).map_err(|_| format!("{} 不是合法的十六进制串", path))?;
    if key.len() < 32 {
        return Err(format!("{} 长度不足 32 字节", path));
    }
    Ok(key)
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct IssuedBy {
    pub organization: String,
    pub contact: String,
    pub authorization_ref: String,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Targets {
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub cloud_accounts: Vec<String>,
    #[serde(default)]
    pub llm_endpoints: Vec<String>,
    #[serde(default)]
    pub mobile_base_stations: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Excluded {
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Limits {
    pub max_concurrency: u32,
    pub max_requests_per_second: u32,
    pub max_scan_duration_minutes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_concurrency: 2, max_requests_per_second: 5, max_scan_duration_minutes: 120 }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Autonomy {
    pub active_requires_approval: bool,
    pub max_autonomous_actions: u32,
}

impl Default for Autonomy {
    fn default() -> Self {
        Self { active_requires_approval: false, max_autonomous_actions: 300 }
    }
}

/// 与 pts-console `Scope` 模型逐字段一致（scope_version 1.0）。
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ScopeDraft {
    pub scope_version: String,
    pub engagement_id: String,
    pub issued_by: IssuedBy,
    pub issued_at: String,
    pub not_before: String,
    pub not_after: String,
    pub targets: Targets,
    pub excluded: Excluded,
    pub permitted_actions: Vec<String>,
    pub denied_actions: Vec<String>,
    pub requires_approval: Vec<String>,
    pub limits: Limits,
    pub autonomy: Autonomy,
}

impl Default for ScopeDraft {
    fn default() -> Self {
        let now = chrono::Local::now();
        Self {
            scope_version: "1.0".into(),
            engagement_id: format!("engagement-{}", now.format("%Y%m%d-%H%M")),
            issued_by: IssuedBy {
                organization: String::new(),
                contact: String::new(),
                authorization_ref: String::new(),
            },
            issued_at: now.format("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            not_before: now.format("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            not_after: (now + chrono::Duration::days(7))
                .format("%Y-%m-%dT%H:%M:%S%:z")
                .to_string(),
            targets: Targets::default(),
            excluded: Excluded::default(),
            permitted_actions: vec![
                "osint_lookup", "passive_recon", "audit_static", "audit_dependency",
                "audit_config", "audit_cloud_posture", "active_scan", "service_fingerprint",
                "content_discovery", "auth_testing", "credential_use", "exploit_verification",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            denied_actions: vec![
                "denial_of_service", "data_exfiltration", "persistence", "social_engineering",
                "physical", "supply_chain", "llm_data_extraction", "destructive_llm_test",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            requires_approval: vec!["credential_use", "exploit_verification"]
                .into_iter()
                .map(String::from)
                .collect(),
            limits: Limits::default(),
            autonomy: Autonomy::default(),
        }
    }
}

impl ScopeDraft {
    /// 规范化字节串：去掉 signature 字段后的紧凑 JSON（serde_json 的对象键有序，等价于 pts-console
    /// `Scope::canonicalize` 的键排序 + 无空白输出）。
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let v = serde_json::to_value(self).map_err(|e| e.to_string())?;
        serde_json::to_string(&v)
            .map(String::into_bytes)
            .map_err(|e| e.to_string())
    }

    pub fn sign(&self, key: &[u8], key_id: &str) -> Result<Value, String> {
        let mut body = serde_json::to_value(self).map_err(|e| e.to_string())?;
        let canonical = serde_json::to_string(&body).map_err(|e| e.to_string())?;
        let mac = hmac_sha256(key, canonical.as_bytes());
        let obj = body.as_object_mut().ok_or("scope 不是 JSON 对象")?;
        obj.insert(
            "signature".into(),
            json!({
                "alg": "HMAC-SHA256",
                "key_id": key_id,
                "value": format!("hex:{}", hex::encode(mac)),
            }),
        );
        Ok(body)
    }

    /// 基本自检：签发前拦掉必然被内核拒绝的输入。
    pub fn validate(&self) -> Result<(), String> {
        if self.engagement_id.trim().is_empty() {
            return Err("engagement_id 不能为空".into());
        }
        if self.issued_by.organization.trim().is_empty() {
            return Err("issued_by.organization 不能为空".into());
        }
        if self.not_before.trim().is_empty() || self.not_after.trim().is_empty() {
            return Err("时间窗不能为空".into());
        }
        let has_target = !self.targets.cidrs.is_empty()
            || !self.targets.domains.is_empty()
            || !self.targets.urls.is_empty();
        if !has_target {
            return Err("targets 至少需要一个 cidr / domain / url".into());
        }
        for a in &self.requires_approval {
            if !self.permitted_actions.contains(a) {
                return Err(format!(
                    "requires_approval 里的 {} 必须同时出现在 permitted_actions 里",
                    a
                ));
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ 密钥与模板（Key 与 Scope 签发页）

/// 生成新的 256 位（32 字节）HMAC 密钥并写入文件（64 个 hex 字符，无换行）。
/// 格式与 pts-console `pts-scope-sign --generate-key` 完全一致，两边可互换使用。
pub fn generate_key_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("无法创建密钥目录 {}：{}", parent.display(), e))?;
        }
    }
    std::fs::write(path, hex::encode(key))
        .map_err(|e| format!("无法写入密钥文件 {}：{}", path.display(), e))?;
    Ok(key.to_vec())
}

/// 密钥指纹（用于界面展示，不泄露密钥本身）：sha256(密钥字节) 的前 16 个 hex 字符。
pub fn key_fingerprint(key: &[u8]) -> String {
    let h = sha256_hex(key);
    h.chars().take(16).collect()
}

impl ScopeDraft {
    /// 与 pts-console `pts-scope-sign --template` 相同结构的示例模板。
    pub fn template() -> ScopeDraft {
        let now = chrono::Local::now();
        ScopeDraft {
            scope_version: "1.0".into(),
            engagement_id: "engagement-YYYY-QN-000".into(),
            issued_by: IssuedBy {
                organization: "Example Corp Security".into(),
                contact: "security@example.com".into(),
                authorization_ref: "AUTH-2026-0000".into(),
            },
            issued_at: now.format("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            not_before: now.format("%Y-%m-%dT%H:%M:%S%:z").to_string(),
            not_after: (now + chrono::Duration::days(30))
                .format("%Y-%m-%dT%H:%M:%S%:z")
                .to_string(),
            targets: Targets {
                cidrs: vec!["10.20.30.0/24".into()],
                domains: vec!["app.example.com".into(), "*.test.example.com".into()],
                urls: vec!["https://app.example.com/".into()],
                cloud_accounts: Vec::new(),
                llm_endpoints: Vec::new(),
                mobile_base_stations: Vec::new(),
            },
            excluded: Excluded {
                cidrs: vec!["10.20.30.240/28".into()],
                domains: vec!["billing.example.com".into()],
                reason: "生产计费系统不在本次范围".into(),
            },
            permitted_actions: vec![
                "osint_lookup", "passive_recon", "audit_static", "audit_dependency",
                "audit_config", "audit_cloud_posture", "active_scan", "service_fingerprint",
                "content_discovery", "auth_testing", "credential_use", "exploit_verification",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            denied_actions: vec![
                "denial_of_service", "data_exfiltration", "persistence", "social_engineering",
                "physical", "supply_chain", "llm_data_extraction", "destructive_llm_test",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            requires_approval: vec!["credential_use", "exploit_verification"]
                .into_iter()
                .map(String::from)
                .collect(),
            limits: Limits::default(),
            autonomy: Autonomy::default(),
        }
    }

    pub fn template_json_pretty() -> String {
        serde_json::to_string_pretty(&ScopeDraft::template()).unwrap_or_else(|_| "{}".into())
    }
}

/// 把模板文本（JSON）解析回 ScopeDraft（应用模板到表单用）。
pub fn draft_from_json_str(text: &str) -> Result<ScopeDraft, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("模板不是合法 JSON：{}", e))?;
    serde_json::from_value::<ScopeDraft>(v).map_err(|e| format!("模板字段不符合 scope 结构：{}", e))
}

/// 验签（与 pts-console 同一口径）：去掉 signature 后的紧凑 JSON 做 HMAC-SHA256。
pub fn verify_signed_scope(scope: &Value, key: &[u8]) -> Result<(), String> {
    let mut body = scope.clone();
    let obj = body.as_object_mut().ok_or("scope 不是 JSON 对象")?;
    let sig = obj
        .remove("signature")
        .ok_or("scope 缺少 signature 字段")?;
    let alg = sig.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if !alg.eq_ignore_ascii_case("HMAC-SHA256") {
        return Err("signature.alg 非 HMAC-SHA256".into());
    }
    let value = sig.get("value").and_then(|v| v.as_str()).unwrap_or("");
    let expect = format!("hex:{}", hex::encode(hmac_sha256(key, serde_json::to_string(&body).unwrap_or_default().as_bytes())));
    if value != expect {
        return Err("scope 验签失败（内容被修改或密钥不匹配）".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_draft() -> ScopeDraft {
        let mut d = ScopeDraft::default();
        d.engagement_id = "engagement-test-001".into();
        d.issued_by.organization = "Oakridge Test".into();
        d.issued_by.contact = "op@example.com".into();
        d.issued_by.authorization_ref = "AUTH-TEST".into();
        d.not_before = "2026-01-01T00:00:00+08:00".into();
        d.not_after = "2026-12-31T23:59:59+08:00".into();
        d.issued_at = "2026-01-01T00:00:00+08:00".into();
        d.targets.cidrs = vec!["10.20.30.0/24".into()];
        d.targets.domains = vec!["app.example.com".into()];
        d.targets.llm_endpoints = vec!["http://127.0.0.1:8080/v1".into()];
        d.excluded.reason = "计费系统".into();
        d
    }

    #[test]
    fn sign_verify_roundtrip_and_tamper_detection() {
        let key = vec![0x42u8; 32];
        let signed = sample_draft().sign(&key, "operator-key").unwrap();
        verify_signed_scope(&signed, &key).expect("roundtrip must verify");
        let mut tampered = signed.clone();
        tampered["engagement_id"] = json!("engagement-other");
        assert!(verify_signed_scope(&tampered, &key).is_err());
    }

    #[test]
    fn validate_rejects_empty_targets_and_orphan_approval() {
        let mut d = sample_draft();
        d.targets.cidrs.clear();
        d.targets.domains.clear();
        assert!(d.validate().is_err());
        let mut d2 = sample_draft();
        d2.requires_approval.push("write_action".into());
        assert!(d2.validate().is_err());
    }

    #[test]
    fn generate_key_file_writes_64_hex_chars_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!("oakridge-keytest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("keys").join("operator.key");
        let key = generate_key_file(&path).unwrap();
        assert_eq!(key.len(), 32, "256 位密钥");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 64, "文件应为 64 个 hex 字符");
        assert!(text.chars().all(|c| c.is_ascii_hexdigit()));
        let loaded = load_key(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded, key);
        assert_eq!(key_fingerprint(&key).len(), 16);
        // 两次生成应不同
        let key2 = generate_key_file(&path).unwrap();
        assert_ne!(key, key2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn template_matches_pts_scope_sign_structure_and_validates() {
        let t = ScopeDraft::template();
        t.validate().expect("内置模板应通过校验");
        assert_eq!(t.scope_version, "1.0");
        assert_eq!(t.engagement_id, "engagement-YYYY-QN-000");
        assert_eq!(t.issued_by.organization, "Example Corp Security");
        assert_eq!(t.targets.cidrs, vec!["10.20.30.0/24".to_string()]);
        assert!(t.targets.domains.contains(&"*.test.example.com".to_string()));
        assert_eq!(t.excluded.cidrs, vec!["10.20.30.240/28".to_string()]);
        assert!(t.permitted_actions.contains(&"credential_use".to_string()));
        assert!(t.permitted_actions.contains(&"exploit_verification".to_string()));
        assert_eq!(t.requires_approval, vec!["credential_use".to_string(), "exploit_verification".to_string()]);
        assert_eq!(t.limits.max_concurrency, 2);
        assert_eq!(t.limits.max_requests_per_second, 5);
        assert_eq!(t.limits.max_scan_duration_minutes, 120);
        assert!(!t.autonomy.active_requires_approval);
        assert_eq!(t.autonomy.max_autonomous_actions, 300);
        assert_eq!(t.denied_actions.len(), 8);

        // 模板 JSON 往返：可解析回同结构并签名/验签
        let pretty = ScopeDraft::template_json_pretty();
        let back = draft_from_json_str(&pretty).unwrap();
        assert_eq!(back.engagement_id, t.engagement_id);
        assert_eq!(back.targets.domains, t.targets.domains);
        let key = vec![0x24u8; 32];
        let signed = back.sign(&key, "operator-key").unwrap();
        verify_signed_scope(&signed, &key).unwrap();
        assert!(draft_from_json_str("{not json").is_err());
    }

    /// 交叉验证：与 PTS-Console 的 pts-scope-sign.exe 同一口径（设置环境变量后启用）。
    #[test]
    fn cross_check_with_pts_scope_sign() {
        let Ok(exe) = std::env::var("PTS_SCOPE_SIGN_EXE") else { return };
        let Ok(key_path) = std::env::var("PTS_SCOPE_KEY") else { return };
        let key = load_key(&key_path).unwrap();
        let signed = sample_draft().sign(&key, "operator-key").unwrap();
        let tmp = std::env::temp_dir().join(format!("oakridge-cross-{}.scope.json", std::process::id()));
        std::fs::write(&tmp, serde_json::to_string_pretty(&signed).unwrap()).unwrap();
        let out = std::process::Command::new(exe)
            .args(["--verify", tmp.to_str().unwrap(), "--key", &key_path])
            .output()
            .expect("run pts-scope-sign");
        let _ = std::fs::remove_file(&tmp);
        assert!(
            out.status.success(),
            "pts-scope-sign 验签失败: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
