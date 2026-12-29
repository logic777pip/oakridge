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
