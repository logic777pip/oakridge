use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum AgentKind {
    Red,
    Blue,
    Memdebug,
}

impl AgentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentKind::Red => "red",
            AgentKind::Blue => "blue",
            AgentKind::Memdebug => "memdebug",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            AgentKind::Red => "PTS-Console 红队",
            AgentKind::Blue => "Bluebox 蓝队",
            AgentKind::Memdebug => "MemDebug 动态分析",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "red" | "pts" | "pts-console" | "红队" => Some(AgentKind::Red),
            "blue" | "bluebox" | "蓝队" => Some(AgentKind::Blue),
            "memdebug" | "mem" | "动态" => Some(AgentKind::Memdebug),
            _ => None,
        }
    }
    pub fn all() -> [AgentKind; 3] {
        [AgentKind::Red, AgentKind::Blue, AgentKind::Memdebug]
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct PlanTask {
    pub id: String,
    pub agent: AgentKind,
    pub title: String,
    pub objective: String,
    /// red: 动作类别（active_scan 等，需在 scope.permitted_actions 内）；
    /// blue: bluebox 任务类型（status/search/contain_block/extract_payload/prepare_dynamic_analysis/...）；
    /// memdebug: 固定 dynamic_analyze。
    pub action: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub expected: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub updated_at: String,
}

impl PlanTask {
    pub fn new(agent: AgentKind, seq: usize) -> Self {
        Self {
            id: format!("{}-{}", agent.as_str(), format!("{:04}", seq)),
            agent,
            title: String::new(),
            objective: String::new(),
            action: String::new(),
            targets: Vec::new(),
            params: Value::Null,
            rationale: String::new(),
            expected: String::new(),
            status: "pending".into(),
            result: String::new(),
            updated_at: String::new(),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Asset {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Hypothesis {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub basis: String,
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct RecommendedTask {
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub objective: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub expected: String,
}

/// LLM 一次调用返回的分析结果（单次调用同时出评估与建议任务，避免多轮往返烧 token）。
#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Analysis {
    #[serde(default)]
    pub assessment: String,
    #[serde(default)]
    pub assets: Vec<Asset>,
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default)]
    pub constraints: Vec<String>,
    #[serde(default)]
    pub recommended_tasks: Vec<RecommendedTask>,
}

impl Analysis {
    pub fn to_tasks(&self, start_seq: usize) -> Vec<PlanTask> {
        let mut out = Vec::new();
        for (i, r) in self.recommended_tasks.iter().enumerate() {
            let Some(kind) = AgentKind::from_str(&r.agent) else { continue };
            let mut t = PlanTask::new(kind, start_seq + i);
            t.title = r.title.clone();
            t.objective = r.objective.clone();
            t.action = r.action.clone();
            t.targets = r.targets.clone();
            t.params = r.params.clone();
            t.rationale = r.rationale.clone();
            t.expected = r.expected.clone();
            out.push(t);
        }
        out
    }
}

/// 送给模型的系统提示：刻意精简（约 300 token），并约束输出 schema。
pub const SYSTEM_PROMPT: &str = "你是 oakridge 编排层（只分析与编排，不执行任何实际操作）。\
输入是授权范围内的情报与目标，输出给三个执行 agent 的任务建议：\
red=PTS-Console 授权渗透（action 取 scope 动作类别如 active_scan/service_fingerprint/content_discovery/auth_testing，敏感动作需 requires_approval）；\
blue=Bluebox 蓝队应急（action 取 status/search/contain_block/contain_unblock/extract_payload/prepare_dynamic_analysis）；\
memdebug=MemDebug 动态 payload 分析（action 固定 dynamic_analyze，params 含 payload_path、sha256）。\
禁止建议 scope 之外的目标、禁止 denial_of_service/data_exfiltration/persistence/social_engineering 等禁止动作。\
只输出一个 JSON 对象，不要解释、不要 markdown。schema:\
{\"assessment\":\"≤120字\",\"assets\":[{\"kind\":\"ip|domain|url|host|binary\",\"value\":\"...\",\"notes\":\"...\"}],\
\"hypotheses\":[{\"title\":\"...\",\"confidence\":\"low|medium|high\",\"basis\":\"...\"}],\
\"constraints\":[\"...\"],\
\"recommended_tasks\":[{\"agent\":\"red|blue|memdebug\",\"title\":\"...\",\"objective\":\"...\",\"action\":\"...\",\"targets\":[\"...\"],\"params\":{},\"rationale\":\"...\",\"expected\":\"...\"}]}";

pub fn build_user_prompt(
    intel: &str,
    targets: &[String],
    engagement: &str,
    permitted: &[String],
    requires_approval: &[String],
    max_intel_chars: usize,
) -> String {
    let intel_t = crate::llm::truncate_middle(intel, max_intel_chars);
    format!(
        "engagement={}\npermitted_actions={}\nrequires_approval={}\ntargets={}\n情报:\n{}",
        engagement,
        permitted.join(","),
        requires_approval.join(","),
        targets.join(","),
        intel_t
    )
}

// ------------------------------------------------------------------ 自动编排循环

/// LLM 在每一轮之后返回的决策：进展评估 + 是否达成 + 下一轮任务。
#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct LoopDecision {
    #[serde(default)]
    pub assessment: String,
    #[serde(default)]
    pub goal_achieved: bool,
    /// in_progress | achieved | blocked
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub next_tasks: Vec<RecommendedTask>,
}

/// 已执行任务的一行摘要（送进循环分析提示用；result 已截断）。
pub struct ExecutedSummary {
    pub id: String,
    pub agent: String,
    pub action: String,
    pub status: String,
    pub result: String,
}

/// 循环中每轮分析用的系统提示（精简，约束只输出一个 JSON 对象）。
pub const LOOP_SYSTEM_PROMPT: &str = "你是 oakridge 自动编排层（只分析与编排，不执行任何实际操作）。\
输入：目标、授权动作、已执行任务及结果摘要。输出：进展评估 + 目标是否达成 + 下一轮任务。\
只输出一个 JSON 对象，不要解释、不要 markdown。schema:\
{\"assessment\":\"≤100字进展评估\",\"goal_achieved\":true|false,\"status\":\"in_progress|achieved|blocked\",\
\"next_tasks\":[{\"agent\":\"red|blue|memdebug\",\"title\":\"...\",\"objective\":\"...\",\"action\":\"...\",\"targets\":[\"...\"],\"params\":{},\"rationale\":\"...\",\"expected\":\"...\"}]}。\
规则：1) 目标已达成→goal_achieved=true 且 next_tasks=[]；2) 不要重复仅得到相同结果的任务；\
3) next_tasks 不超过每轮上限；4) 只针对授权范围内目标，禁止 denial_of_service/data_exfiltration/persistence/social_engineering；\
5) red 的 action 取 scope 动作类别（active_scan/service_fingerprint/content_discovery/auth_testing 等，敏感动作需 requires_approval）；\
blue 取 status/search/read_report/extract_payload/prepare_dynamic_analysis/contain_block/contain_unblock/whitelist_add/whitelist_remove/kape；\
memdebug 固定 dynamic_analyze（params 含 payload_path）；\
6) token 预算有限，选能推进目标的最小任务集；无法推进时 status=blocked。";

/// 拼装循环分析的用户提示：目标 + 授权动作 + 「最近执行的若干任务及结果摘要」。
///
/// 省 token 的关键：
///   * 只发一轮摘要（不是全部日志），每个结果按 max_result_chars 截断；
///   * 摘要总长不超过 max_total_chars（从最新往前填，旧的省略并标注条数）；
///   * intel 只在第 0 轮（初始规划）附带，之后不再重复发送。
pub fn build_loop_prompt(
    goal: &str,
    intel: &str,
    round: usize,
    max_rounds: usize,
    tokens_left: usize,
    permitted: &[String],
    executed: &[ExecutedSummary],
    max_result_chars: usize,
    max_total_chars: usize,
) -> String {
    let mut out = String::new();
    out.push_str("goal: ");
    out.push_str(&crate::llm::truncate_middle(goal, 600));
    out.push('\n');
    out.push_str(&format!(
        "round: {}/{}\ntokens_left: {}\npermitted_actions: {}\n",
        round,
        max_rounds,
        tokens_left,
        permitted.join(",")
    ));
    if round == 0 {
        out.push_str("intel:\n");
        out.push_str(&crate::llm::truncate_middle(intel, 2000));
        out.push('\n');
    }
    out.push_str("executed (latest first):\n");
    if executed.is_empty() {
        out.push_str("(none)\n");
        return out;
    }
    let mut lines: Vec<String> = Vec::new();
    let mut used = 0usize;
    let mut omitted = 0usize;
    for e in executed.iter().rev() {
        let snippet = crate::llm::truncate_middle(&e.result.replace('\n', " "), max_result_chars);
        let line = format!("[{}] {} {} {} :: {}\n", e.id, e.agent, e.action, e.status, snippet);
        let len = line.chars().count();
        if used + len > max_total_chars {
            omitted += 1;
            continue;
        }
        used += len;
        lines.push(line);
    }
    for l in lines.iter().rev() {
        out.push_str(l);
    }
    if omitted > 0 {
        out.push_str(&format!("…（更早的 {} 条已省略）\n", omitted));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(id: &str, result: &str) -> ExecutedSummary {
        ExecutedSummary {
            id: id.into(),
            agent: "red".into(),
            action: "active_scan".into(),
            status: "done".into(),
            result: result.into(),
        }
    }

    #[test]
    fn loop_prompt_is_bounded_and_keeps_latest() {
        let mut executed = Vec::new();
        for i in 0..30 {
            executed.push(ex(&format!("red-{:04}", i), &"x".repeat(400)));
        }
        let p = build_loop_prompt("达成目标", "情报内容", 2, 5, 1000, &["active_scan".into()], &executed, 120, 1200);
        assert!(p.chars().count() <= 1600, "prompt not bounded: {}", p.chars().count());
        assert!(p.contains("red-0029"), "latest task must be present");
        assert!(p.contains("已省略"), "omitted older tasks should be noted");
        assert!(!p.contains("intel:"), "intel only in round 0");
    }

    #[test]
    fn loop_prompt_round0_includes_intel() {
        let p = build_loop_prompt("目标", "INTEL-XYZ", 0, 5, 1000, &[], &[], 120, 1200);
        assert!(p.contains("intel:"));
        assert!(p.contains("INTEL-XYZ"));
        assert!(p.contains("(none)"));
    }

    #[test]
    fn loop_decision_parses() {
        let d: LoopDecision = serde_json::from_str(
            r#"{"assessment":"ok","goal_achieved":false,"status":"in_progress","next_tasks":[{"agent":"blue","action":"status","targets":[]}]}"#,
        ).unwrap();
        assert!(!d.goal_achieved);
        assert_eq!(d.next_tasks.len(), 1);
        assert_eq!(d.next_tasks[0].agent, "blue");
    }
}
