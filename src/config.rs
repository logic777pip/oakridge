use serde::{Deserialize, Serialize};
use std::fs;

use crate::util::{data_dir, random_hex};

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct LlmConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: String,
    pub temperature: f64,
    /// 单次回复的 token 上限。压到 1024 左右即可覆盖"分析 + 建议任务"的 JSON。
    pub max_tokens: u32,
    pub timeout_seconds: u64,
    /// 送进模型的情报文本截断长度（字符）。超出部分只保留首尾摘要，避免一次塞爆上下文。
    pub max_intel_chars: usize,
    /// 召回任务结果时每条截断长度（字符）。
    pub max_result_chars: usize,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:8080/v1".into(),
            model: String::new(),
            api_key: String::new(),
            temperature: 0.2,
            max_tokens: 1024,
            timeout_seconds: 120,
            max_intel_chars: 4000,
            max_result_chars: 500,
        }
    }
}

/// 下发目标（agent 端点）。
///
/// `token` 同时是：
///   - 本机请求的 X-Agent-Token 头（明文值）；
///   - 非本机（白名单主机）请求的预共享主密钥（hex，经 HKDF 式派生为 AES-256-GCM / HMAC 密钥）。
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct AgentEndpoint {
    pub enabled: bool,
    pub base_url: String,
    pub token: String,
    /// 强制加密信封（即使目标是回环地址）。非回环目标始终强制加密。
    #[serde(default)]
    pub force_encrypt: bool,
}

impl Default for AgentEndpoint {
    fn default() -> Self {
        Self {
            enabled: true,
            base_url: String::new(),
            token: String::new(),
            force_encrypt: false,
        }
    }
}

impl AgentEndpoint {
    pub fn needs_envelope(&self) -> bool {
        self.force_encrypt
            || !crate::util::is_loopback_host(&crate::util::host_of_url(&self.base_url))
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct PathsConfig {
    pub pts_console_dir: String,
    pub scope_key: String,
    pub scope_key_id: String,
    pub bluebox_dir: String,
    pub memdebug_dir: String,
}

impl Default for PathsConfig {
    fn default() -> Self {
        // 默认留空/相对路径：各工具的本地安装位置由操作员在「模型与设置」里填写。
        Self {
            pts_console_dir: String::new(),
            scope_key: "keys/operator.key".into(),
            scope_key_id: "operator-key".into(),
            bluebox_dir: String::new(),
            memdebug_dir: String::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct LocalApiConfig {
    pub bind: String,
    pub port: u16,
    pub token: String,
}

impl Default for LocalApiConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 8721,
            token: random_hex(24),
        }
    }
}

/// 自动编排循环参数（「任务编排」页可调；随 config.json 持久化）。
///
/// 循环：下发任务 → 三个 agent 行动 → 回传结果 → oakridge 分析结果并下发下一轮，
/// 直到 LLM 判断目标达成 / 无新任务 / 触及任一上限 / 操作员停止 / 等待回传超时。
/// 这些上限就是「少烧 token」的硬闸门：每一轮都只在预算内分析一份压缩摘要。
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct LoopConfig {
    /// 最大轮次（第 1 轮 = 初始任务；之后每轮由 LLM 根据回传结果决定是否继续）
    pub max_rounds: usize,
    /// 每轮最多下发几个任务
    pub max_tasks_per_round: usize,
    /// 整个循环最多下发多少任务
    pub max_tasks_total: usize,
    /// 循环 token 预算（服务端 usage.total_tokens，缺失时按字符估算）；到顶即停止并在状态里说明
    pub token_budget: usize,
    /// 单个任务等待回传结果的最长时间（秒）；超时记 failed 并继续判断
    pub wait_timeout_s: u64,
}

impl Default for LoopConfig {
    fn default() -> Self {
        Self {
            max_rounds: 5,
            max_tasks_per_round: 4,
            max_tasks_total: 20,
            token_budget: 30000,
            wait_timeout_s: 300,
        }
    }
}

/// RAG 向量知识库参数（红队/蓝队方法论语料；本地哈希嵌入，不消耗 token）。
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RagConfig {
    /// 是否在提示词里注入知识片段
    pub enabled: bool,
    /// 每次检索返回的最大知识片段数（K1..Kn）
    pub top_k: usize,
    /// 每个知识片段的最大字符数（送进提示词的摘要长度）
    pub max_snippet_chars: usize,
    /// 最低余弦相似度阈值（低于它的片段不注入）
    pub min_score: f32,
    /// 额外语料目录（相对 data 目录或绝对路径）；data/kb 始终会被读取
    pub kb_dir: String,
}

impl Default for RagConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            top_k: 3,
            max_snippet_chars: 240,
            min_score: 0.05,
            kb_dir: String::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, Default)]
pub struct Config {
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub pts_console: AgentEndpoint,
    #[serde(default)]
    pub bluebox: AgentEndpoint,
    #[serde(default)]
    pub memdebug: AgentEndpoint,
    #[serde(default)]
    pub paths: PathsConfig,
    #[serde(default)]
    pub local_api: LocalApiConfig,
    #[serde(rename = "loop", default)]
    pub loop_cfg: LoopConfig,
    #[serde(default)]
    pub rag: RagConfig,
}

impl Config {
    pub fn path() -> std::path::PathBuf {
        data_dir().join("config.json")
    }

    pub fn load() -> Self {
        let mut cfg: Config = fs::read_to_string(Self::path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if cfg.pts_console.base_url.is_empty() {
            cfg.pts_console.base_url = "http://127.0.0.1:8721".into();
        }
        if cfg.bluebox.base_url.is_empty() {
            cfg.bluebox.base_url = "http://127.0.0.1:8730".into();
        }
        if cfg.memdebug.base_url.is_empty() {
            cfg.memdebug.base_url = "http://127.0.0.1:8740".into();
        }
        if cfg.local_api.token.is_empty() {
            cfg.local_api.token = random_hex(24);
        }
        if cfg.local_api.bind.is_empty() {
            cfg.local_api.bind = "127.0.0.1".into();
        }
        if cfg.local_api.port == 0 {
            cfg.local_api.port = 8721;
        }
        let ld = LoopConfig::default();
        if cfg.loop_cfg.max_rounds == 0 {
            cfg.loop_cfg.max_rounds = ld.max_rounds;
        }
        if cfg.loop_cfg.max_tasks_per_round == 0 {
            cfg.loop_cfg.max_tasks_per_round = ld.max_tasks_per_round;
        }
        if cfg.loop_cfg.max_tasks_total == 0 {
            cfg.loop_cfg.max_tasks_total = ld.max_tasks_total;
        }
        if cfg.loop_cfg.token_budget == 0 {
            cfg.loop_cfg.token_budget = ld.token_budget;
        }
        if cfg.loop_cfg.wait_timeout_s == 0 {
            cfg.loop_cfg.wait_timeout_s = ld.wait_timeout_s;
        }
        if cfg.rag.top_k == 0 {
            cfg.rag.top_k = RagConfig::default().top_k;
        }
        if cfg.rag.max_snippet_chars == 0 {
            cfg.rag.max_snippet_chars = RagConfig::default().max_snippet_chars;
        }
        if cfg.rag.min_score <= 0.0 {
            cfg.rag.min_score = RagConfig::default().min_score;
        }
        let _ = cfg.save();
        cfg
    }

    pub fn save(&self) -> Result<(), String> {
        fs::create_dir_all(data_dir()).map_err(|e| e.to_string())?;
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(Self::path(), text).map_err(|e| e.to_string())?;
        // pts-console 读取的本地接口描述（地址 + 令牌），可直接粘贴到 pts-console 的 config/oakridge.json
        let descriptor = serde_json::json!({
            "base_url": format!("http://{}:{}", self.local_api.bind, self.local_api.port),
            "token": self.local_api.token,
            "hint": "PTS-Console 只接受本机回环地址的 oakridge 本地接口（config/oakridge.json）",
        });
        let _ = fs::write(
            data_dir().join("oakridge_endpoint.json"),
            serde_json::to_string_pretty(&descriptor).unwrap_or_default(),
        );
        Ok(())
    }
}
