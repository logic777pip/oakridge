//! guard — 防幻觉校验（确定性、无网络、可单测）。
//!
//! LLM 的输出只当作「建议」。在建议进入任务计划之前，由本模块做硬校验：
//!
//!   1. **引用校验**：`evidence_refs` 与任务的 `basis` 只能引用输入里实际存在的编号
//!      （已执行任务的 id，或知识片段编号 K1..Kn）。不存在的引用一律剔除；
//!      任务若提供了 basis 但全是伪造引用，则整条丢弃（无依据的建议不执行）。
//!   2. **目标校验**：red 任务的 targets 必须落在授权 scope 的 targets 内且不在 excluded 内
//!      （CIDR 包含 / 域名精确与单层通配 / URL 主机）；越界目标被剔除，剩余为空则丢弃该任务。
//!   3. **动作校验**：red 任务的 action 必须在 scope 的 permitted_actions 内，否则丢弃；
//!      memdebug 任务的 action 归一化为 `dynamic_analyze`。
//!   4. **状态归一化**：`goal_achieved=true` 时 status 规整为 `achieved`。
//!
//! 校验结果写进 `GroundingReport`，由编排层记入循环日志与审计 —— 被剔除的内容可见、可追责。

use serde_json::Value;
use std::net::Ipv4Addr;

use crate::plan::{AgentKind, LoopDecision, RecommendedTask};

#[derive(Clone, Debug, Default)]
pub struct ScopeTargets {
    pub cidrs: Vec<String>,
    pub domains: Vec<String>,
    pub urls: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub excluded_domains: Vec<String>,
}

fn str_list(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

fn parse_ipv4(s: &str) -> Option<u32> {
    s.trim().parse::<Ipv4Addr>().ok().map(u32::from)
}

/// "a.b.c.d" 或 "a.b.c.d/len" → (网络地址, 前缀长度)
fn parse_cidr(s: &str) -> Option<(u32, u8)> {
    let t = s.trim();
    let (ip_part, len) = match t.split_once('/') {
        Some((a, b)) => (a, b.trim().parse::<u8>().ok()?),
        None => (t, 32u8),
    };
    if len > 32 {
        return None;
    }
    let ip = parse_ipv4(ip_part)?;
    let mask = if len == 0 { 0u32 } else { u32::MAX << (32 - len) };
    Some((ip & mask, len))
}

fn cidr_contains(cidr: &str, ip: u32) -> bool {
    match parse_cidr(cidr) {
        Some((net, len)) => {
            let mask = if len == 0 { 0u32 } else { u32::MAX << (32 - len) };
            (ip & mask) == net
        }
        None => false,
    }
}

/// sub 是否完全被 sup 覆盖（user 的 CIDR 落在授权 CIDR 内）。
fn cidr_covered(sub: &str, sup: &str) -> bool {
    match (parse_cidr(sub), parse_cidr(sup)) {
        (Some((snet, slen)), Some((_, suplen))) => {
            if slen < suplen {
                return false;
            }
            let mask = if suplen == 0 { 0u32 } else { u32::MAX << (32 - suplen) };
            (snet & mask) == (parse_cidr(sup).unwrap().0 & mask)
        }
        _ => false,
    }
}

/// 域名匹配：精确匹配 + 通配符 `*.x.com` 只匹配一层子域（与 pts-console 的 TargetMatcher 同口径）。
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().trim_end_matches('.').to_lowercase();
    let h = host.trim().trim_end_matches('.').to_lowercase();
    if p.is_empty() || h.is_empty() {
        return false;
    }
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some(rest) = h.strip_suffix(&format!(".{}", suffix)) {
            return !rest.is_empty() && !rest.contains('.');
        }
    }
    false
}

fn host_of_url(s: &str) -> String {
    let t = s.trim();
    let rest = t.split("://").nth(1).unwrap_or(t);
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    if let Some(stripped) = hostport.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            return stripped[..end].to_lowercase();
        }
    }
    hostport.split(':').next().unwrap_or("").to_lowercase()
}

fn looks_like_url(s: &str) -> bool {
    let t = s.trim().to_lowercase();
    t.starts_with("http://") || t.starts_with("https://")
}

/// URL 是否落在一条授权 URL 之下：必须边界匹配（`https://a.com` 不能匹配 `https://a.com.evil.com/`）。
fn url_under(target: &str, allowed: &str) -> bool {
    let t = target.trim().to_lowercase();
    let u = allowed.trim().to_lowercase();
    if t == u {
        return true;
    }
    if u.ends_with('/') {
        return t.starts_with(&u);
    }
    match t.strip_prefix(&u) {
        Some(rest) => rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('#'),
        None => false,
    }
}

impl ScopeTargets {
    pub fn from_scope_json(v: &Value) -> Self {
        let t = v.get("targets").cloned().unwrap_or(Value::Null);
        let e = v.get("excluded").cloned().unwrap_or(Value::Null);
        Self {
            cidrs: str_list(&t, "cidrs"),
            domains: str_list(&t, "domains"),
            urls: str_list(&t, "urls"),
            excluded_cidrs: str_list(&e, "cidrs"),
            excluded_domains: str_list(&e, "domains"),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty() && self.domains.is_empty() && self.urls.is_empty()
    }

    fn domain_allowed(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_lowercase();
        if h.is_empty() {
            return false;
        }
        if self.excluded_domains.iter().any(|p| domain_matches(p, &h)) {
            return false;
        }
        self.domains.iter().any(|p| domain_matches(p, &h))
    }

    fn ip_allowed(&self, ip: u32) -> bool {
        if self.excluded_cidrs.iter().any(|c| cidr_contains(c, ip)) {
            return false;
        }
        self.cidrs.iter().any(|c| cidr_contains(c, ip))
    }

    /// 目标是否在授权范围内（且不在 excluded 内）。
    pub fn allowed(&self, target: &str) -> bool {
        let t = target.trim();
        if t.is_empty() {
            return false;
        }
        if looks_like_url(t) {
            if self.urls.iter().any(|u| url_under(t, u)) {
                return true;
            }
            let host = host_of_url(t);
            if let Some(ip) = parse_ipv4(&host) {
                return self.ip_allowed(ip);
            }
            return self.domain_allowed(&host);
        }
        // 纯 IP
        if let Some(ip) = parse_ipv4(t) {
            return self.ip_allowed(ip);
        }
        // 纯 CIDR
        if t.contains('/') && parse_cidr(t).is_some() {
            if self.excluded_cidrs.iter().any(|c| cidr_covered(t, c)) {
                return false;
            }
            return self.cidrs.iter().any(|c| cidr_covered(t, c));
        }
        // IPv6 字面量：只做精确白名单匹配
        if t.contains(':') && t.parse::<std::net::Ipv6Addr>().is_ok() {
            return self.cidrs.iter().any(|c| c.eq_ignore_ascii_case(t));
        }
        // 主机名（可能带 :port）
        let host = t.split(':').next().unwrap_or(t);
        self.domain_allowed(host)
    }
}

/// 一次校验的结果：哪些引用有效、哪些被剔除、哪些任务被丢弃及原因。
#[derive(Clone, Debug, Default)]
pub struct GroundingReport {
    pub valid_refs: Vec<String>,
    pub invalid_refs: Vec<String>,
    pub dropped_tasks: Vec<String>,
    pub dropped_targets: Vec<String>,
    pub notes: Vec<String>,
}

impl GroundingReport {
    pub fn has_findings(&self) -> bool {
        !self.invalid_refs.is_empty() || !self.dropped_tasks.is_empty() || !self.dropped_targets.is_empty()
    }

    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        parts.push(format!("有效引用 {}", self.valid_refs.len()));
        if !self.invalid_refs.is_empty() {
            parts.push(format!("剔除不存在的引用 {} 条（{}）", self.invalid_refs.len(), self.invalid_refs.join(",")));
        }
        if !self.dropped_targets.is_empty() {
            parts.push(format!("剔除越界目标 {} 个（{}）", self.dropped_targets.len(), self.dropped_targets.join(",")));
        }
        if !self.dropped_tasks.is_empty() {
            parts.push(format!("剔除无依据/越权任务 {} 条（{}）", self.dropped_tasks.len(), self.dropped_tasks.join("；")));
        }
        if !self.notes.is_empty() {
            parts.push(self.notes.join("；"));
        }
        parts.join("；")
    }
}

fn normalize_ref(s: &str) -> String {
    let t = s.trim().trim_matches(|c| c == '[' || c == ']').trim();
    if t.len() >= 2 && (t.starts_with('K') || t.starts_with('k')) && t[1..].chars().all(|c| c.is_ascii_digit()) {
        return format!("K{}", &t[1..]);
    }
    t.to_string()
}

fn partition_refs(refs: &[String], valid: &[String]) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for r in refs {
        let nr = normalize_ref(r);
        if nr.is_empty() {
            continue;
        }
        if valid.iter().any(|v| v.eq_ignore_ascii_case(&nr)) {
            if !ok.iter().any(|x: &String| x.eq_ignore_ascii_case(&nr)) {
                ok.push(nr);
            }
        } else {
            bad.push(nr);
        }
    }
    (ok, bad)
}

/// 校验一组任务建议；`executed_ids` 是已执行任务 id，`knowledge_refs` 是知识片段编号
/// （K1..Kn 与块 id 都可引用），`permitted` 为 scope 的 permitted_actions（空 = 未授权任何动作）。
pub fn validate_tasks(
    tasks: &mut Vec<RecommendedTask>,
    executed_ids: &[String],
    knowledge_refs: &[String],
    scope: &ScopeTargets,
    permitted: &[String],
    report: &mut GroundingReport,
) {
    let mut valid: Vec<String> = Vec::new();
    valid.extend(executed_ids.iter().cloned());
    valid.extend(knowledge_refs.iter().cloned());

    let mut kept: Vec<RecommendedTask> = Vec::new();
    for mut t in tasks.drain(..) {
        let label = if t.title.trim().is_empty() { t.action.clone() } else { t.title.clone() };

        // 1) basis 引用校验
        if !t.basis.is_empty() {
            let (ok, bad) = partition_refs(&t.basis, &valid);
            for b in &bad {
                if !report.invalid_refs.iter().any(|x| x.eq_ignore_ascii_case(b)) {
                    report.invalid_refs.push(b.clone());
                }
            }
            if !ok.is_empty() {
                for o in &ok {
                    if !report.valid_refs.iter().any(|x| x.eq_ignore_ascii_case(o)) {
                        report.valid_refs.push(o.clone());
                    }
                }
            }
            t.basis = ok;
            if t.basis.is_empty() {
                report.dropped_tasks.push(format!("{}（依据引用均不存在）", label));
                continue;
            }
        }

        // 2) agent 归一化
        let Some(kind) = AgentKind::from_str(&t.agent) else {
            report.dropped_tasks.push(format!("{}（未知 agent：{}）", label, t.agent));
            continue;
        };
        t.agent = kind.as_str().to_string();

        // 3) 按 agent 做动作 / 目标校验
        match kind {
            AgentKind::Red => {
                if !permitted.iter().any(|a| a == &t.action) {
                    report.dropped_tasks.push(format!("{}（red 动作 {} 不在 permitted_actions 内）", label, t.action));
                    continue;
                }
                if !scope.is_empty() && !t.targets.is_empty() {
                    let mut kept_t: Vec<String> = Vec::new();
                    for tg in &t.targets {
                        if scope.allowed(tg) {
                            kept_t.push(tg.clone());
                        } else {
                            report.dropped_targets.push(tg.clone());
                        }
                    }
                    if kept_t.is_empty() {
                        report.dropped_tasks.push(format!("{}（red 目标均不在授权范围）", label));
                        continue;
                    }
                    t.targets = kept_t;
                }
            }
            AgentKind::Memdebug => {
                if !t.action.eq_ignore_ascii_case("dynamic_analyze") {
                    report.notes.push(format!("{}：memdebug action 归一化为 dynamic_analyze", label));
                    t.action = "dynamic_analyze".into();
                }
            }
            AgentKind::Blue => {
                // blue 任务类型白名单（只提示，不丢弃：bluebox 可能新增类型）
                const BLUE_KINDS: &[&str] = &[
                    "status", "search", "read_report", "extract_payload", "prepare_dynamic_analysis",
                    "contain_block", "contain_unblock", "whitelist_add", "whitelist_remove", "kape",
                ];
                if !t.action.is_empty() && !BLUE_KINDS.iter().any(|k| *k == t.action) {
                    report.notes.push(format!("{}：blue 动作 {} 不在已知类型内（仍下发，由 bluebox 裁决）", label, t.action));
                }
            }
        }
        kept.push(t);
    }
    *tasks = kept;
}

/// 校验一轮循环决策：返回 GroundingReport（并就地清洗 decision）。
pub fn validate_loop_decision(
    d: &mut LoopDecision,
    executed_ids: &[String],
    knowledge_refs: &[String],
    scope: &ScopeTargets,
    permitted: &[String],
) -> GroundingReport {
    let mut report = GroundingReport::default();
    let mut valid: Vec<String> = Vec::new();
    valid.extend(executed_ids.iter().cloned());
    valid.extend(knowledge_refs.iter().cloned());

    if !d.evidence_refs.is_empty() {
        let (ok, bad) = partition_refs(&d.evidence_refs, &valid);
        report.valid_refs.extend(ok.clone());
        report.invalid_refs.extend(bad);
        d.evidence_refs = ok;
    }
    validate_tasks(&mut d.next_tasks, executed_ids, knowledge_refs, scope, permitted, &mut report);
    if d.goal_achieved && !d.status.eq_ignore_ascii_case("achieved") {
        d.status = "achieved".into();
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scope() -> ScopeTargets {
        ScopeTargets::from_scope_json(&json!({
            "targets": {"cidrs": ["10.20.30.0/24"], "domains": ["app.example.com", "*.test.example.com"], "urls": ["https://app.example.com/"]},
            "excluded": {"cidrs": ["10.20.30.240/28"], "domains": ["billing.example.com"]}
        }))
    }

    fn task(agent: &str, action: &str, targets: &[&str], basis: &[&str]) -> RecommendedTask {
        RecommendedTask {
            agent: agent.into(),
            title: format!("{} {}", agent, action),
            objective: "obj".into(),
            action: action.into(),
            targets: targets.iter().map(|s| s.to_string()).collect(),
            params: Value::Null,
            rationale: String::new(),
            expected: String::new(),
            basis: basis.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn scope_target_matching_rules() {
        let s = scope();
        assert!(s.allowed("10.20.30.5"), "CIDR 内地址");
        assert!(s.allowed("10.20.30.0/24"), "同范围 CIDR");
        assert!(!s.allowed("10.20.30.250"), "excluded 优先");
        assert!(!s.allowed("10.20.31.5"), "范围外");
        assert!(s.allowed("app.example.com"), "精确域名");
        assert!(s.allowed("a.test.example.com"), "单层通配");
        assert!(!s.allowed("a.b.test.example.com"), "多级不匹配通配");
        assert!(!s.allowed("test.example.com"), "裸域不匹配通配");
        assert!(!s.allowed("billing.example.com"), "excluded 域名");
        assert!(!s.allowed("evil.com"), "无关域名");
        assert!(s.allowed("https://app.example.com/login"), "授权 URL 前缀");
        assert!(s.allowed("http://10.20.30.5:8080/x"), "URL 主机在 CIDR 内");
        assert!(!s.allowed("https://app.example.com.evil.com/"), "后缀伪装");
        assert!(!s.allowed(""), "空");
    }

    #[test]
    fn invalid_refs_are_stripped_and_ungrounded_tasks_dropped() {
        let mut d = LoopDecision {
            assessment: "ok".into(),
            goal_achieved: false,
            status: "in_progress".into(),
            evidence_refs: vec!["red-0001".into(), "red-9999".into(), "K1".into(), "K7".into()],
            next_tasks: vec![
                task("red", "active_scan", &["10.20.30.5"], &["red-0001", "K1"]),
                task("red", "service_fingerprint", &["10.20.30.6"], &["red-0404"]),
                task("blue", "status", &[], &[]),
            ],
        };
        let rep = validate_loop_decision(
            &mut d,
            &["red-0001".into()],
            &["K1".into(), "K2".into()],
            &scope(),
            &["active_scan".into(), "service_fingerprint".into()],
        );
        assert_eq!(d.evidence_refs, vec!["red-0001".to_string(), "K1".to_string()]);
        assert!(rep.invalid_refs.contains(&"red-9999".to_string()));
        assert!(rep.invalid_refs.contains(&"K7".to_string()));
        assert!(rep.invalid_refs.contains(&"red-0404".to_string()));
        assert_eq!(d.next_tasks.len(), 2, "仅存在伪造依据的任务被丢: {:?}", d.next_tasks);
        assert_eq!(d.next_tasks[0].basis, vec!["red-0001".to_string(), "K1".to_string()]);
        assert_eq!(d.next_tasks[1].agent, "blue");
        assert!(rep.has_findings());
        assert!(rep.summary().contains("剔除不存在的引用"));
    }

    #[test]
    fn out_of_scope_targets_and_unpermitted_actions_dropped() {
        let mut d = LoopDecision {
            next_tasks: vec![
                task("red", "active_scan", &["10.20.30.5", "8.8.8.8", "billing.example.com"], &[]),
                task("red", "active_scan", &["8.8.8.8"], &[]),
                task("red", "exploit_verification", &["10.20.30.5"], &[]),
                task("red", "service_fingerprint", &["app.example.com"], &[]),
                task("memdebug", "analyze", &[], &[]),
            ],
            ..Default::default()
        };
        let rep = validate_loop_decision(
            &mut d,
            &[],
            &[],
            &scope(),
            &["active_scan".into(), "service_fingerprint".into()],
        );
        // 第一条：越界目标被剔除，保留 10.20.30.5
        assert_eq!(d.next_tasks[0].targets, vec!["10.20.30.5".to_string()]);
        assert!(rep.dropped_targets.contains(&"8.8.8.8".to_string()));
        assert!(rep.dropped_targets.contains(&"billing.example.com".to_string()));
        // 第二条（目标全越界）、第三条（动作未授权）被丢
        assert_eq!(d.next_tasks.len(), 3, "{:?}", d.next_tasks);
        assert!(rep.dropped_tasks.iter().any(|x| x.contains("red 目标均不在授权范围")));
        assert!(rep.dropped_tasks.iter().any(|x| x.contains("不在 permitted_actions")));
        // memdebug 动作被归一化
        let md = d.next_tasks.iter().find(|t| t.agent == "memdebug").unwrap();
        assert_eq!(md.action, "dynamic_analyze");
    }

    #[test]
    fn achieved_status_normalized_and_empty_permitted_blocks_red() {
        let mut d = LoopDecision {
            goal_achieved: true,
            status: "in_progress".into(),
            next_tasks: vec![task("red", "active_scan", &["10.20.30.5"], &[])],
            ..Default::default()
        };
        let rep = validate_loop_decision(&mut d, &[], &[], &scope(), &[]);
        assert_eq!(d.status, "achieved");
        assert!(d.next_tasks.is_empty(), "未授权任何动作时 red 任务应被剔除");
        assert!(rep.dropped_tasks[0].contains("不在 permitted_actions"));
    }

    #[test]
    fn ref_normalization_accepts_brackets_and_lowercase_k() {
        assert_eq!(normalize_ref("[K3]"), "K3");
        assert_eq!(normalize_ref(" k3 "), "K3");
        assert_eq!(normalize_ref("red-0001"), "red-0001");
        let mut d = LoopDecision {
            evidence_refs: vec!["[K1]".into(), "[red-0002]".into()],
            ..Default::default()
        };
        let rep = validate_loop_decision(&mut d, &["red-0002".into()], &["K1".into()], &scope(), &[]);
        assert_eq!(d.evidence_refs.len(), 2);
        assert!(rep.invalid_refs.is_empty());
    }
}
