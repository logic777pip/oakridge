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
    /// 依据引用：已执行任务的 id（如 red-0001）或知识片段编号（K1..Kn）。防幻觉校验会核对它们是否存在。
    #[serde(default)]
    pub basis: Vec<String>,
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

/// 送给模型的系统提示（初始情报分析）：面向红队/蓝队 + 防幻觉硬规则 + 输出 schema。
/// 刻意精简，且把「不得编造」「必须给依据」写进硬规则里 —— 后续 guard 模块还会做确定性校验。
pub const SYSTEM_PROMPT: &str = "你是 oakridge 编排层（只做分析与编排，不执行任何实际操作）。\
输入是授权范围内的情报、目标与知识片段（[K#]，红队/蓝队方法论），输出资产、假设与下发任务建议。\
执行 agent 与 action：\
red=PTS-Console 授权渗透（action 取 scope 动作类别如 active_scan/service_fingerprint/content_discovery/auth_testing/credential_use/exploit_verification，敏感动作需 requires_approval）；\
blue=Bluebox 蓝队应急（action 取 status/search/read_report/extract_payload/prepare_dynamic_analysis/contain_block/contain_unblock/whitelist_add/whitelist_remove/kape）；\
memdebug=MemDebug 动态 payload 分析（action 固定 dynamic_analyze，params 含 payload_path、sha256）。\
防幻觉硬规则：1) 只依据输入情报与 [K#] 知识，不得编造 IP/域名/端口/版本/CVE/命令输出；2) assets 的 value 必须逐字来自输入情报；\
3) hypotheses 必须标注 confidence 与 basis（引用输入事实或 K#）；4) 任务必须给出 rationale（机制依据）、expected（可证伪的预期观察）与 basis（引用输入事实或 K#）；\
5) 禁止建议 scope 之外的目标与 denial_of_service/data_exfiltration/persistence/social_engineering 等禁止动作；6) token 预算有限，只给最能推进目标的最小任务集；信息不足就少给任务，不要硬凑。\
只输出一个 JSON 对象，不要解释、不要 markdown。schema:\
{\"assessment\":\"≤120字\",\"assets\":[{\"kind\":\"ip|domain|url|host|binary\",\"value\":\"...\",\"notes\":\"...\"}],\
\"hypotheses\":[{\"title\":\"...\",\"confidence\":\"low|medium|high\",\"basis\":\"...\"}],\
\"constraints\":[\"...\"],\
\"recommended_tasks\":[{\"agent\":\"red|blue|memdebug\",\"title\":\"...\",\"objective\":\"...\",\"action\":\"...\",\"targets\":[\"...\"],\"params\":{},\"rationale\":\"...\",\"expected\":\"...\",\"basis\":[\"K#或情报原文片段\"]}]}";

/// 初始分析输出不是合法 JSON 时的一次修复提示（把原文改写成符合 schema 的 JSON）。
pub const ANALYZE_REPAIR_PROMPT: &str = "你是 oakridge 编排层。把用户给的文本改写成单个合法 JSON 对象，字段\
 assessment、assets、hypotheses、constraints、recommended_tasks。只输出 JSON，不要解释、不要 markdown；\
不得新增原文没有的事实、目标、编号或 action。";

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

/// 初始情报分析的用户提示 = 基础输入 + RAG 知识片段（[K1]..[Kn]）。
pub fn build_analyze_prompt(
    intel: &str,
    targets: &[String],
    engagement: &str,
    permitted: &[String],
    requires_approval: &[String],
    max_intel_chars: usize,
    knowledge: &[KnowledgeSnippet],
) -> String {
    let mut s = build_user_prompt(intel, targets, engagement, permitted, requires_approval, max_intel_chars);
    let k = format_knowledge(knowledge);
    if !k.is_empty() {
        s.push('\n');
        s.push_str(&k);
    }
    s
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
    /// 评估所依据的引用（已执行任务 id 或知识片段 K1..Kn）；不存在的引用会被防幻觉校验剔除
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    #[serde(default)]
    pub next_tasks: Vec<RecommendedTask>,
}

/// 送进提示词的一条知识片段（label 为 K1..Kn，正文已截断到上限）。
#[derive(Clone, Debug)]
pub struct KnowledgeSnippet {
    pub label: String,
    pub title: String,
    pub text: String,
}

impl From<&crate::rag::Hit> for KnowledgeSnippet {
    fn from(h: &crate::rag::Hit) -> Self {
        Self { label: h.label.clone(), title: h.title.clone(), text: h.text.clone() }
    }
}

/// 把知识片段渲染成提示词里的一段（带 [K#] 编号，供模型引用与后续防幻觉校验）。
pub fn format_knowledge(snippets: &[KnowledgeSnippet]) -> String {
    if snippets.is_empty() {
        return String::new();
    }
    let mut s = String::from("knowledge (只能引用下列编号，不得编造编号):\n");
    for k in snippets {
        s.push_str(&format!("[{}] {} — {}\n", k.label, k.title, k.text.replace('\n', " ")));
    }
    s
}

/// 已执行任务的一行摘要（送进循环分析提示用；result 已截断）。
pub struct ExecutedSummary {
    pub id: String,
    pub agent: String,
    pub action: String,
    pub status: String,
    pub result: String,
}

/// 循环中每轮分析用的系统提示（面向红队/蓝队 + 防幻觉硬规则 + 引用要求）。
pub const LOOP_SYSTEM_PROMPT: &str = "你是 oakridge 自动编排层（只做分析与编排，不执行任何实际操作）。\
输入：目标、授权动作、已执行任务及结果摘要（[任务id]）、知识片段（[K1]..[Kn]）。输出：进展评估、目标是否达成、下一轮任务。\
防幻觉硬规则：1) 评估只能引用输入中实际存在的任务 id 或 K#，写进 evidence_refs，不得引用不存在的编号；\
2) 结果摘要里没有的结论一律标为「假设」，不得写成事实；不得编造端口/版本/CVE/命令输出；\
3) 目标已达成→goal_achieved=true、status=achieved、next_tasks=[]；4) 不要重复已得到相同结果的任务；\
5) red 的 targets 必须在授权范围内、action 在 permitted_actions 内（敏感动作需 requires_approval）；\
6) 每个任务写 basis（引用任务 id 或 K#）、rationale（机制依据）、expected（可证伪的预期观察）；\
7) 无法推进→status=blocked 并说明缺什么；8) token 预算有限，选能推进目标的最小任务集。\
只输出一个 JSON 对象，不要解释、不要 markdown。schema:\
{\"assessment\":\"≤100字进展评估\",\"goal_achieved\":true|false,\"status\":\"in_progress|achieved|blocked\",\
\"evidence_refs\":[\"任务id或K#\"],\
\"next_tasks\":[{\"agent\":\"red|blue|memdebug\",\"title\":\"...\",\"objective\":\"...\",\"action\":\"...\",\"targets\":[\"...\"],\"params\":{},\"rationale\":\"...\",\"expected\":\"...\",\"basis\":[\"任务id或K#\"]}]}。\
规则：next_tasks 不超过每轮上限；只针对授权范围内目标，禁止 denial_of_service/data_exfiltration/persistence/social_engineering；\
red 的 action 取 scope 动作类别（active_scan/service_fingerprint/content_discovery/auth_testing 等）；\
blue 取 status/search/read_report/extract_payload/prepare_dynamic_analysis/contain_block/contain_unblock/whitelist_add/whitelist_remove/kape；\
memdebug 固定 dynamic_analyze（params 含 payload_path）。";

/// 循环输出不是合法 JSON 时的一次修复提示（只做格式改写，不许新增事实）。
pub const LOOP_REPAIR_PROMPT: &str = "你是 oakridge 自动编排层。把用户给的文本改写成单个合法 JSON 对象，字段\
 assessment、goal_achieved、status、evidence_refs、next_tasks。只输出 JSON，不要解释、不要 markdown；\
不得新增原文没有的事实、目标、action 或编号。";

/// 拼装循环分析的用户提示：目标 + 授权动作 + 「最近执行的若干任务及结果摘要」+ RAG 知识片段。
///
/// 省 token 的关键：
///   * 只发一轮摘要（不是全部日志），每个结果按 max_result_chars 截断；
///   * 摘要总长不超过 max_total_chars（从最新往前填，旧的省略并标注条数）；
///   * intel 只在第 0 轮（初始规划）附带，之后不再重复发送；
///   * 知识片段数量与长度都由调用方（top_k / max_snippet_chars）严格限定。
pub fn build_loop_prompt(
    goal: &str,
    intel: &str,
    round: usize,
    max_rounds: usize,
    tokens_left: usize,
    permitted: &[String],
    executed: &[ExecutedSummary],
    knowledge: &[KnowledgeSnippet],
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
    } else {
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
    }
    let k = format_knowledge(knowledge);
    if !k.is_empty() {
        out.push_str(&k);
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

    fn ks(label: &str, title: &str, text: &str) -> KnowledgeSnippet {
        KnowledgeSnippet { label: label.into(), title: title.into(), text: text.into() }
    }

    #[test]
    fn loop_prompt_is_bounded_and_keeps_latest() {
        let mut executed = Vec::new();
        for i in 0..30 {
            executed.push(ex(&format!("red-{:04}", i), &"x".repeat(400)));
        }
        let p = build_loop_prompt("达成目标", "情报内容", 2, 5, 1000, &["active_scan".into()], &executed, &[], 120, 1200);
        assert!(p.chars().count() <= 1600, "prompt not bounded: {}", p.chars().count());
        assert!(p.contains("red-0029"), "latest task must be present");
        assert!(p.contains("已省略"), "omitted older tasks should be noted");
        assert!(!p.contains("intel:"), "intel only in round 0");
    }

    #[test]
    fn loop_prompt_round0_includes_intel() {
        let p = build_loop_prompt("目标", "INTEL-XYZ", 0, 5, 1000, &[], &[], &[], 120, 1200);
        assert!(p.contains("intel:"));
        assert!(p.contains("INTEL-XYZ"));
        assert!(p.contains("(none)"));
    }

    #[test]
    fn loop_prompt_includes_knowledge_with_labels() {
        let knowledge = vec![
            ks("K1", "红队 · 证据", "不得凭版本号推断 CVE"),
            ks("K2", "蓝队 · 封禁", "封禁必须带 TTL 且可回滚"),
        ];
        let p = build_loop_prompt(
            "目标",
            "",
            2,
            5,
            1000,
            &["active_scan".into()],
            &[ex("red-0001", "done")],
            &knowledge,
            120,
            1200,
        );
        assert!(p.contains("[K1] 红队 · 证据"));
        assert!(p.contains("[K2] 蓝队 · 封禁"));
        assert!(p.contains("knowledge (只能引用下列编号"));
        // 知识总长始终有界：2 条 × 每条短句
        assert!(p.chars().count() <= 1200);
    }

    #[test]
    fn analyze_prompt_includes_knowledge_only_when_present() {
        let base = build_analyze_prompt("情报", &["10.0.0.1".into()], "eng", &["active_scan".into()], &[], 500, &[]);
        assert!(!base.contains("knowledge"));
        let with_k = build_analyze_prompt(
            "情报",
            &["10.0.0.1".into()],
            "eng",
            &["active_scan".into()],
            &[],
            500,
            &[ks("K1", "共享 · 范围", "目标必须在授权范围")],
        );
        assert!(with_k.contains("[K1] 共享 · 范围"));
        assert!(with_k.contains("目标必须在授权范围"));
    }

    #[test]
    fn prompts_carry_anti_hallucination_rules() {
        for p in [SYSTEM_PROMPT, LOOP_SYSTEM_PROMPT] {
            assert!(p.contains("不得编造"), "缺少防幻觉规则");
            assert!(p.contains("basis"), "缺少依据要求");
            assert!(p.contains("red") && p.contains("blue"), "缺少红蓝队 agent 说明");
            assert!(p.contains("只输出一个 JSON 对象"));
        }
        assert!(LOOP_REPAIR_PROMPT.contains("不得新增"));
    }

    #[test]
    fn loop_decision_parses_with_refs_and_basis() {
        let d: LoopDecision = serde_json::from_str(
            r#"{"assessment":"ok","goal_achieved":false,"status":"in_progress","evidence_refs":["red-0001","K1"],"next_tasks":[{"agent":"blue","action":"status","targets":[],"basis":["red-0001"]}]}"#,
        ).unwrap();
        assert!(!d.goal_achieved);
        assert_eq!(d.evidence_refs, vec!["red-0001".to_string(), "K1".to_string()]);
        assert_eq!(d.next_tasks.len(), 1);
        assert_eq!(d.next_tasks[0].agent, "blue");
        assert_eq!(d.next_tasks[0].basis, vec!["red-0001".to_string()]);
        // 老格式（无 evidence_refs / basis）仍可解析
        let old: LoopDecision = serde_json::from_str(
            r#"{"assessment":"ok","status":"in_progress","next_tasks":[{"agent":"red","action":"active_scan"}]}"#,
        ).unwrap();
        assert!(old.evidence_refs.is_empty());
        assert!(old.next_tasks[0].basis.is_empty());
    }
}
