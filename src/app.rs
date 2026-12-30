use eframe::egui;
use serde_json::Value;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use crate::audit::AuditLog;
use crate::bus::{self, Shared};
use crate::config::Config;
use crate::guard;
use crate::llm;
use crate::loopctl::{self, LoopVerdict};
use crate::plan::{self, AgentKind, Analysis, PlanTask};
use crate::rag;
use crate::scope::{self, ScopeDraft};
use crate::util::{data_dir, now_iso};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Settings,
    Intel,
    Plan,
    Scope,
    Agents,
    Audit,
}

/// 防幻觉校验所需的上下文：有哪些引用合法、授权范围与动作。
#[derive(Clone, Default)]
struct GuardCtx {
    executed_ids: Vec<String>,
    knowledge_refs: Vec<String>,
    scope: guard::ScopeTargets,
    permitted: Vec<String>,
}

enum Bg {
    Models(Result<Vec<String>, String>),
    Analyzed(Result<Analysis, String>, String),
    Dispatched(String, AgentKind, Result<Value, String>),
    Polled(String, AgentKind, Result<Value, String>),
    Health(usize, Result<Value, String>),
    /// 自动编排循环：LLM 返回的下一步决策 + 本次消耗的 token + 防幻觉校验上下文
    LoopPlanned(Result<plan::LoopDecision, String>, usize, GuardCtx),
}

pub struct App {
    cfg: Config,
    shared: Shared,
    audit: AuditLog,
    tab: Tab,

    models: Vec<String>,
    llm_msg: String,

    intel: String,
    targets_text: String,
    analysis: Option<Analysis>,
    analysis_msg: String,
    last_intel_hash: String,

    plan: Vec<PlanTask>,
    plan_seq: usize,
    plan_msg: String,

    scope: ScopeDraft,
    scope_cidrs: String,
    scope_domains: String,
    scope_urls: String,
    scope_llm: String,
    scope_excl_cidrs: String,
    scope_excl_domains: String,
    scope_permitted: String,
    scope_requires: String,
    scope_cloud: String,
    scope_mobile: String,
    scope_active_requires_approval: bool,
    scope_max_autonomous_actions: u32,
    scope_template_json: String,
    scope_signed_json: String,
    scope_key_msg: String,
    scope_key_overwrite: bool,
    scope_msg: String,
    confirm_open: bool,
    confirm_checked: bool,
    operator: String,

    agent_msgs: [String; 3],

    audit_msg: String,

    tx: Sender<Bg>,
    rx: Receiver<Bg>,
    busy_llm: bool,
    last_poll: Instant,
    server_msg: String,

    // ---- 自动编排循环（下发 → 行动 → 回传 → 再分析 → 再下发，直至目标达成）
    loop_goal: String,
    loop_active: bool,
    loop_planning: bool,
    loop_round: usize,
    loop_round_ids: Vec<String>,
    loop_dispatched_total: usize,
    loop_tokens_used: usize,
    loop_wait_started: Instant,
    loop_status: String,
    loop_log: Vec<String>,
    red_seen: usize,

    // ---- RAG 向量知识库（红队/蓝队 + 共享防幻觉规则）
    kb: rag::KnowledgeBase,
    kb_status: String,
    /// 最近一次分析注入的知识片段编号（K1..Kn 与其块 id），用于防幻觉校验
    last_knowledge_refs: Vec<String>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        let cfg = Config::load();
        let shared = bus::new_shared();
        let mut server_msg = String::new();
        match bus::start_local_server(
            shared.clone(),
            cfg.local_api.bind.clone(),
            cfg.local_api.port,
            cfg.local_api.token.clone(),
        ) {
            Ok(port) => server_msg = format!("本地接口已启动：http://{}:{}", cfg.local_api.bind, port),
            Err(e) => server_msg = format!("本地接口未启动：{}", e),
        }
        let (tx, rx) = channel();
        let operator = std::env::var("USERNAME").unwrap_or_else(|_| "operator".into());
        let (kb, kb_status) = if cfg.rag.enabled {
            let k = rag::KnowledgeBase::load(&cfg.rag);
            let st = k.status.clone();
            (k, st)
        } else {
            (rag::KnowledgeBase::build(&[], &[]), "RAG 已禁用".into())
        };
        Self {
            cfg,
            shared,
            audit: AuditLog::new(),
            tab: Tab::Settings,
            models: Vec::new(),
            llm_msg: String::new(),
            intel: String::new(),
            targets_text: String::new(),
            analysis: None,
            analysis_msg: String::new(),
            last_intel_hash: String::new(),
            plan: Vec::new(),
            plan_seq: 1,
            plan_msg: String::new(),
            scope: ScopeDraft::default(),
            scope_cidrs: String::new(),
            scope_domains: String::new(),
            scope_urls: String::new(),
            scope_llm: "http://127.0.0.1:8080/v1".into(),
            scope_excl_cidrs: String::new(),
            scope_excl_domains: String::new(),
            scope_permitted: "osint_lookup,passive_recon,audit_static,audit_dependency,audit_config,audit_cloud_posture,active_scan,service_fingerprint,content_discovery,auth_testing,credential_use,exploit_verification".into(),
            scope_requires: "credential_use,exploit_verification".into(),
            scope_cloud: String::new(),
            scope_mobile: String::new(),
            scope_active_requires_approval: false,
            scope_max_autonomous_actions: 300,
            scope_template_json: ScopeDraft::template_json_pretty(),
            scope_signed_json: String::new(),
            scope_key_msg: String::new(),
            scope_key_overwrite: false,
            scope_msg: String::new(),
            confirm_open: false,
            confirm_checked: false,
            operator,
            agent_msgs: [String::new(), String::new(), String::new()],
            audit_msg: String::new(),
            tx,
            rx,
            busy_llm: false,
            last_poll: Instant::now() - Duration::from_secs(10),
            server_msg,
            loop_goal: String::new(),
            loop_active: false,
            loop_planning: false,
            loop_round: 0,
            loop_round_ids: Vec::new(),
            loop_dispatched_total: 0,
            loop_tokens_used: 0,
            loop_wait_started: Instant::now(),
            loop_status: String::new(),
            loop_log: Vec::new(),
            red_seen: 0,
            kb,
            kb_status,
            last_knowledge_refs: Vec::new(),
        }
    }

    fn targets(&self) -> Vec<String> {
        split_list(&self.targets_text)
    }

    fn draft_from_fields(&self) -> ScopeDraft {
        let mut d = self.scope.clone();
        d.targets.cidrs = split_list(&self.scope_cidrs);
        d.targets.domains = split_list(&self.scope_domains);
        d.targets.urls = split_list(&self.scope_urls);
        d.targets.cloud_accounts = split_list(&self.scope_cloud);
        d.targets.mobile_base_stations = split_list(&self.scope_mobile);
        d.targets.llm_endpoints = split_list(&self.scope_llm);
        d.excluded.cidrs = split_list(&self.scope_excl_cidrs);
        d.excluded.domains = split_list(&self.scope_excl_domains);
        d.permitted_actions = split_list(&self.scope_permitted);
        d.requires_approval = split_list(&self.scope_requires);
        d.autonomy.active_requires_approval = self.scope_active_requires_approval;
        d.autonomy.max_autonomous_actions = self.scope_max_autonomous_actions;
        d
    }

    /// 把 ScopeDraft 的全部字段回填到 UI 表单。
    fn apply_draft_to_fields(&mut self, d: &ScopeDraft) {
        self.scope = d.clone();
        self.scope_cidrs = d.targets.cidrs.join(", ");
        self.scope_domains = d.targets.domains.join(", ");
        self.scope_urls = d.targets.urls.join(", ");
        self.scope_cloud = d.targets.cloud_accounts.join(", ");
        self.scope_mobile = d.targets.mobile_base_stations.join(", ");
        self.scope_llm = d.targets.llm_endpoints.join(", ");
        self.scope_excl_cidrs = d.excluded.cidrs.join(", ");
        self.scope_excl_domains = d.excluded.domains.join(", ");
        self.scope_permitted = d.permitted_actions.join(", ");
        self.scope_requires = d.requires_approval.join(", ");
        self.scope_active_requires_approval = d.autonomy.active_requires_approval;
        self.scope_max_autonomous_actions = d.autonomy.max_autonomous_actions;
    }

    /// 把内置模板（与 pts-scope-sign --template 同结构）载入表单与模板编辑框。
    fn load_scope_template(&mut self) {
        let d = ScopeDraft::template();
        self.scope_template_json = ScopeDraft::template_json_pretty();
        self.apply_draft_to_fields(&d);
        self.scope_msg = "已载入内置模板（示例值，请按书面授权修改后再签发）".into();
    }

    /// 解析模板编辑框中的 JSON 并应用到表单。
    fn apply_template_json(&mut self) {
        match scope::draft_from_json_str(&self.scope_template_json) {
            Ok(d) => {
                self.apply_draft_to_fields(&d);
                self.scope_msg = "已把模板 JSON 应用到表单".into();
            }
            Err(e) => self.scope_msg = format!("模板 JSON 无法应用：{}", e),
        }
    }

    /// 解析后的密钥文件路径（相对路径相对 oakridge 的 home_dir）。
    fn scope_key_path(&self) -> std::path::PathBuf {
        crate::util::home_path(&self.cfg.paths.scope_key)
    }

    /// 密钥文件状态文本：存在/缺失 + 字节数 + 指纹（不回显密钥本身）。
    fn scope_key_status_text(&self) -> String {
        let path = self.scope_key_path();
        match scope::load_key(&path.to_string_lossy()) {
            Ok(k) => format!(
                "已存在：{}（{} 字节 = {} 位，指纹 {}）",
                path.display(),
                k.len(),
                k.len() * 8,
                scope::key_fingerprint(&k)
            ),
            Err(_) if !path.exists() => format!("尚未生成：{}", path.display()),
            Err(e) => format!("密钥不可用：{}", e),
        }
    }

    /// 生成新的 256 位密钥文件（已存在时需勾选「覆盖已有密钥」）。
    fn generate_scope_key(&mut self) {
        let path = self.scope_key_path();
        if path.exists() && !self.scope_key_overwrite {
            self.scope_key_msg = format!(
                "密钥文件已存在：{}。若确认要覆盖旧密钥（旧 scope 将无法再验签），请勾选「覆盖已有密钥」后再生成。",
                path.display()
            );
            return;
        }
        match scope::generate_key_file(&path) {
            Ok(key) => {
                let fp = scope::key_fingerprint(&key);
                self.scope_key_msg = format!(
                    "已生成 256 位密钥：{}（指纹 {}）。请妥善保管，不要提交到版本库。",
                    path.display(),
                    fp
                );
                let _ = self
                    .audit
                    .append("scope_key_generated", serde_json::json!({"path": path.display().to_string(), "fingerprint": fp}));
                let _ = self.cfg.save();
            }
            Err(e) => self.scope_key_msg = format!("生成密钥失败：{}", e),
        }
    }

    fn intel_hash(&self) -> String {
        scope::sha256_hex(format!("{}\n{}", self.intel, self.targets_text).as_bytes())
    }

    fn prompt_preview(&self) -> (String, usize) {
        let d = self.draft_from_fields();
        let user = plan::build_user_prompt(
            &self.intel,
            &self.targets(),
            &d.engagement_id,
            &d.permitted_actions,
            &d.requires_approval,
            self.cfg.llm.max_intel_chars,
        );
        let mut est = llm::estimate_tokens(plan::SYSTEM_PROMPT) + llm::estimate_tokens(&user);
        if self.cfg.rag.enabled {
            // 知识片段按上限估算（不在这里真的检索，避免每帧重算）
            est += self.cfg.rag.top_k * (self.cfg.rag.max_snippet_chars / 2 + 12);
        }
        (user, est)
    }

    /// 当前已签发 scope 的防幻觉校验上下文（未签发时返回空上下文）。
    fn guard_ctx(&self) -> GuardCtx {
        let st = self.shared.lock().unwrap();
        match &st.signed_scope {
            Some(v) => {
                let permitted = v
                    .pointer("/permitted_actions")
                    .and_then(|x| x.as_array())
                    .map(|a| a.iter().filter_map(|s| s.as_str().map(String::from)).collect())
                    .unwrap_or_default();
                GuardCtx {
                    executed_ids: Vec::new(),
                    knowledge_refs: Vec::new(),
                    scope: guard::ScopeTargets::from_scope_json(v),
                    permitted,
                }
            }
            None => GuardCtx::default(),
        }
    }

    /// 用 RAG 检索知识片段：查询 = 目标 + 输入文本（含最近结果指标），返回 (片段, 全部合法引用编号)。
    fn retrieve_knowledge(&self, query: &str) -> (Vec<plan::KnowledgeSnippet>, Vec<String>) {
        if !self.cfg.rag.enabled || self.kb.chunks.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let hits = self.kb.search(
            query,
            self.cfg.rag.top_k.max(1),
            self.cfg.rag.min_score,
            self.cfg.rag.max_snippet_chars.max(40),
        );
        let snippets: Vec<plan::KnowledgeSnippet> = hits.iter().map(plan::KnowledgeSnippet::from).collect();
        let mut refs: Vec<String> = Vec::new();
        for h in &hits {
            refs.push(h.label.clone());
            refs.push(h.chunk_id.clone());
        }
        (snippets, refs)
    }

    /// 把（可能来自 LLM 的）建议任务经防幻觉校验后加入计划；返回 (加入条数, 校验报告)。
    fn add_recommended_tasks(&mut self, recs: &[plan::RecommendedTask]) -> (usize, guard::GroundingReport) {
        let mut rep = guard::GroundingReport::default();
        let has_scope = self.shared.lock().unwrap().signed_scope.is_some();
        let mut list: Vec<plan::RecommendedTask> = recs.to_vec();
        if has_scope {
            let ctx = self.guard_ctx();
            guard::validate_tasks(
                &mut list,
                &ctx.executed_ids,
                &self.last_knowledge_refs,
                &ctx.scope,
                &ctx.permitted,
                &mut rep,
            );
        } else {
            // 未签发 scope 时只做 agent 归一化，不做范围/动作判定（签发后下发时再拦）
            for t in list.iter_mut() {
                if let Some(k) = AgentKind::from_str(&t.agent) {
                    t.agent = k.as_str().to_string();
                }
            }
        }
        let n = list.len();
        for r in list {
            let Some(kind) = AgentKind::from_str(&r.agent) else { continue };
            let mut t = PlanTask::new(kind, self.plan_seq);
            self.plan_seq += 1;
            t.title = r.title;
            t.objective = r.objective;
            t.action = r.action;
            t.targets = r.targets;
            t.params = r.params;
            t.rationale = r.rationale;
            t.expected = r.expected;
            self.plan.push(t);
        }
        self.sync_red_tasks();
        (n, rep)
    }

    fn handle_bg(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Bg::Models(r) => {
                    self.busy_llm = false;
                    match r {
                        Ok(list) => {
                            self.llm_msg = format!("发现 {} 个模型", list.len());
                            if self.cfg.llm.model.is_empty() {
                                if let Some(first) = list.first() {
                                    self.cfg.llm.model = first.clone();
                                }
                            }
                            self.models = list;
                        }
                        Err(e) => self.llm_msg = format!("拉取模型失败：{}", e),
                    }
                }
                Bg::Analyzed(r, hash) => {
                    self.busy_llm = false;
                    match r {
                        Ok(a) => {
                            self.analysis_msg = format!("分析完成，建议 {} 条任务", a.recommended_tasks.len());
                            self.analysis = Some(a);
                            self.last_intel_hash = hash.clone();
                            let _ = self.audit.append("intel_analyzed", serde_json::json!({"intel_hash": hash}));
                        }
                        Err(e) => self.analysis_msg = format!("分析失败：{}", e),
                    }
                }
                Bg::Dispatched(id, agent, r) => {
                    if let Some(t) = self.plan.iter_mut().find(|t| t.id == id) {
                        t.updated_at = now_iso();
                        match &r {
                            Ok(v) => {
                                let st = v.get("status").and_then(|s| s.as_str()).unwrap_or("accepted");
                                t.status = match st {
                                    "done" => "done".into(),
                                    "running" => "running".into(),
                                    "accepted" => {
                                        if agent == AgentKind::Red {
                                            "queued".into()
                                        } else {
                                            "accepted".into()
                                        }
                                    }
                                    other => other.to_string(),
                                };
                                t.result = compact_result(v);
                                let _ = self.audit.append(
                                    "task_dispatched",
                                    serde_json::json!({"task_id": id, "agent": agent.as_str(), "status": t.status}),
                                );
                            }
                            Err(e) => {
                                t.status = "failed".into();
                                t.result = e.clone();
                                let _ = self.audit.append(
                                    "task_dispatch_failed",
                                    serde_json::json!({"task_id": id, "agent": agent.as_str(), "error": e}),
                                );
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                Bg::Polled(id, _agent, r) => {
                    if let Some(t) = self.plan.iter_mut().find(|t| t.id == id) {
                        match &r {
                            Ok(v) => {
                                let st = v.get("status").and_then(|s| s.as_str()).unwrap_or("").to_string();
                                if !st.is_empty() {
                                    t.status = st;
                                }
                                t.updated_at = now_iso();
                                t.result = compact_result(v);
                            }
                            Err(e) => {
                                t.result = format!("轮询失败：{}", e);
                            }
                        }
                    }
                    ctx.request_repaint();
                }
                Bg::Health(i, r) => {
                    self.agent_msgs[i] = match r {
                        Ok(v) => format!("在线：{}", compact_result(&v)),
                        Err(e) => format!("不可达：{}", e),
                    };
                }
                Bg::LoopPlanned(r, tokens, gctx) => {
                    self.loop_planning = false;
                    self.loop_tokens_used += tokens;
                    if !self.loop_active {
                        // 循环已被操作员停止：丢弃这次决策（token 仍计入已用，如实展示）
                        ctx.request_repaint();
                        return;
                    }
                    match r {
                        Err(e) => {
                            self.loop_stop(&format!("LLM 分析失败：{}", e));
                        }
                        Ok(mut d) => {
                            // 防幻觉校验：剔除不存在的引用 / 越界目标 / 未授权动作的任务
                            let g = guard::validate_loop_decision(
                                &mut d,
                                &gctx.executed_ids,
                                &gctx.knowledge_refs,
                                &gctx.scope,
                                &gctx.permitted,
                            );
                            if g.has_findings() {
                                let s = g.summary();
                                self.loop_note(format!("防幻觉校验：{}", s));
                                let _ = self.audit.append(
                                    "grounding_guard",
                                    serde_json::json!({
                                        "round": self.loop_round,
                                        "invalid_refs": g.invalid_refs,
                                        "dropped_targets": g.dropped_targets,
                                        "dropped_tasks": g.dropped_tasks,
                                        "notes": g.notes,
                                    }),
                                );
                            }
                            if !d.assessment.trim().is_empty() {
                                let a: String = d.assessment.chars().take(200).collect();
                                self.loop_note(format!("评估：{}", a));
                            }
                            if !d.evidence_refs.is_empty() {
                                self.loop_note(format!("依据引用：{}", d.evidence_refs.join(",")));
                            }
                            let verdict = loopctl::evaluate(
                                d.goal_achieved,
                                &d.status,
                                self.loop_round,
                                self.cfg.loop_cfg.max_rounds,
                                self.loop_dispatched_total,
                                self.cfg.loop_cfg.max_tasks_total,
                                self.loop_tokens_used,
                                self.cfg.loop_cfg.token_budget,
                            );
                            if let LoopVerdict::Continue = verdict {
                                let cand = loopctl::eligible_next_tasks(
                                    &d.next_tasks,
                                    &self.plan,
                                    self.cfg.loop_cfg.max_tasks_per_round.max(1),
                                );
                                if cand.is_empty() {
                                    self.loop_stop("模型未给出新的可执行任务（为空或已去重）");
                                } else {
                                    let n = cand.len();
                                    for r in cand {
                                        if let Some(kind) = AgentKind::from_str(&r.agent) {
                                            let mut t = PlanTask::new(kind, self.plan_seq);
                                            self.plan_seq += 1;
                                            t.title = r.title;
                                            t.objective = r.objective;
                                            t.action = r.action;
                                            t.targets = r.targets;
                                            t.params = r.params;
                                            t.rationale = r.rationale;
                                            t.expected = r.expected;
                                            self.plan.push(t);
                                        }
                                    }
                                    self.loop_note(format!("新增 {} 条任务，继续下一轮", n));
                                    self.loop_dispatch_next(ctx);
                                }
                            } else {
                                self.loop_stop(verdict.reason());
                            }
                        }
                    }
                    ctx.request_repaint();
                }
            }
        }
    }

    fn poll_running(&mut self, ctx: &egui::Context) {
        if self.last_poll.elapsed() < Duration::from_secs(2) {
            ctx.request_repaint_after(Duration::from_millis(500));
            return;
        }
        self.last_poll = Instant::now();
        let mut jobs: Vec<(String, AgentKind)> = Vec::new();
        for t in &self.plan {
            if matches!(t.status.as_str(), "running" | "accepted") {
                jobs.push((t.id.clone(), t.agent));
            }
        }
        for (id, agent) in jobs {
            let tx = self.tx.clone();
            match agent {
                AgentKind::Memdebug => {
                    let ep = self.cfg.memdebug.clone();
                    std::thread::spawn(move || {
                        let r = bus::memdebug_task(&ep, &id);
                        let _ = tx.send(Bg::Polled(id, agent, r));
                    });
                }
                AgentKind::Blue => {
                    let ep = self.cfg.bluebox.clone();
                    if ep.needs_envelope() {
                        continue; // 非本机蓝队节点只回 accepted，不做远程轮询
                    }
                    std::thread::spawn(move || {
                        let url = format!("{}/api/agent/v1/tasks/{}", ep.base_url.trim_end_matches('/'), id);
                        let r = bus::http_get_json(&url, Some(&ep.token), 10).and_then(|(c, v)| {
                            if c == 200 {
                                Ok(v)
                            } else {
                                Err(format!("HTTP {}：{}", c, v))
                            }
                        });
                        let _ = tx.send(Bg::Polled(id, agent, r));
                    });
                }
                AgentKind::Red => {}
            }
        }
        if self.plan.iter().any(|t| matches!(t.status.as_str(), "running" | "accepted")) {
            ctx.request_repaint_after(Duration::from_millis(800));
        }
    }

    fn dispatch_pending(&mut self, ctx: &egui::Context) {
        let ids: Vec<String> = self
            .plan
            .iter()
            .filter(|t| matches!(t.status.as_str(), "pending" | "failed"))
            .map(|t| t.id.clone())
            .collect();
        let (red_queued, launched, blocked) = self.dispatch_task_ids(ctx, &ids);
        self.plan_msg = format!(
            "已下发：红队排队 {}（等 PTS-Console 拉取），蓝队/动态分析 {}，被 scope 拦下 {}",
            red_queued, launched, blocked
        );
    }

    /// 下发指定的任务 id 到三个 agent；返回 (红队排队数, 蓝队/动态分析启动数, 被 scope/配置拦下数)。
    fn dispatch_task_ids(&mut self, ctx: &egui::Context, ids: &[String]) -> (usize, usize, usize) {
        let (signed, engagement) = {
            let st = self.shared.lock().unwrap();
            (st.signed_scope.clone(), st.scope_engagement.clone())
        };
        let Some(signed_scope) = signed else {
            self.plan_msg = "未签发 scope：先在「Scope 授权」完成人工确认签发".into();
            return (0, 0, 0);
        };
        let permitted: Vec<String> = signed_scope
            .pointer("/permitted_actions")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let mut red_queued = 0usize;
        let mut launched = 0usize;
        let mut blocked = 0usize;
        for id in ids {
            let Some(idx) = self.plan.iter().position(|t| &t.id == id) else { continue };
            let t = self.plan[idx].clone();
            if !matches!(t.status.as_str(), "pending" | "failed") {
                continue; // 只下发 pending / failed
            }
            match t.agent {
                AgentKind::Red => {
                    if !permitted.contains(&t.action) {
                        self.plan[idx].status = "blocked".into();
                        self.plan[idx].result = format!(
                            "动作 {} 不在已签发 scope 的 permitted_actions 内",
                            t.action
                        );
                        self.plan[idx].updated_at = now_iso();
                        blocked += 1;
                        continue;
                    }
                    self.plan[idx].status = "queued".into();
                    self.plan[idx].updated_at = now_iso();
                    red_queued += 1;
                }
                AgentKind::Blue => {
                    if !self.cfg.bluebox.enabled {
                        self.plan[idx].status = "failed".into();
                        self.plan[idx].result = "bluebox 端点未启用".into();
                        self.plan[idx].updated_at = now_iso();
                        blocked += 1;
                        continue;
                    }
                    self.plan[idx].status = "dispatched".into();
                    self.plan[idx].updated_at = now_iso();
                    let ep = self.cfg.bluebox.clone();
                    let scope_ref = engagement.clone();
                    let tx = self.tx.clone();
                    let task = t.clone();
                    std::thread::spawn(move || {
                        let r = bus::dispatch_bluebox(&ep, &task, &scope_ref);
                        let _ = tx.send(Bg::Dispatched(task.id, task.agent, r));
                    });
                    launched += 1;
                }
                AgentKind::Memdebug => {
                    if !self.cfg.memdebug.enabled {
                        self.plan[idx].status = "failed".into();
                        self.plan[idx].result = "memdebug 端点未启用".into();
                        self.plan[idx].updated_at = now_iso();
                        blocked += 1;
                        continue;
                    }
                    self.plan[idx].status = "dispatched".into();
                    self.plan[idx].updated_at = now_iso();
                    let ep = self.cfg.memdebug.clone();
                    let scope_ref = engagement.clone();
                    let tx = self.tx.clone();
                    let task = t.clone();
                    std::thread::spawn(move || {
                        let r = bus::dispatch_memdebug(&ep, &task, &scope_ref);
                        let _ = tx.send(Bg::Dispatched(task.id, task.agent, r));
                    });
                    launched += 1;
                }
            }
        }
        // 把红队任务同步到共享状态，供 pts-console 的本地接口拉取
        self.sync_red_tasks();
        ctx.request_repaint();
        (red_queued, launched, blocked)
    }

    fn sync_red_tasks(&self) {
        let mut st = self.shared.lock().unwrap();
        st.red_tasks = self.plan.iter().filter(|t| t.agent == AgentKind::Red).cloned().collect();
    }

    // ------------------------------------------------------------------ 自动编排循环
    //
    // 循环：下发任务 → 三个 agent 行动 → 回传结果 → oakridge 分析结果摘要 → 下发下一轮 → …
    // 直到：目标达成 / 模型判断 blocked / 无新任务 / 达到轮次·任务数·token 预算上限 / 操作员停止 /
    //       本轮没有任何任务成功执行（停下来等人工检查，不盲目继续烧 token）。

    fn loop_note(&mut self, s: String) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        self.loop_log.push(format!("{} {}", ts, s));
        if self.loop_log.len() > 300 {
            self.loop_log.remove(0);
        }
    }

    fn loop_stop(&mut self, reason: &str) {
        if !self.loop_active {
            return;
        }
        self.loop_active = false;
        self.loop_planning = false;
        self.loop_round_ids.clear();
        self.loop_status = format!("循环结束：{}", reason);
        self.loop_note(format!("循环结束：{}（轮次 {}，已下发 {} 个任务，tokens {}）",
            reason, self.loop_round, self.loop_dispatched_total, self.loop_tokens_used));
        let _ = self.audit.append(
            "loop_stopped",
            serde_json::json!({
                "reason": reason,
                "rounds": self.loop_round,
                "tasks_dispatched": self.loop_dispatched_total,
                "tokens_used": self.loop_tokens_used,
                "goal": self.loop_goal,
            }),
        );
    }

    /// 把 pts-console 通过本地接口回报的红队任务结果合并回计划（loop / 手动下发都生效）。
    fn merge_red_results(&mut self) {
        let results: Vec<Value> = {
            let st = self.shared.lock().unwrap();
            st.red_results.clone()
        };
        while self.red_seen < results.len() {
            let rec = &results[self.red_seen];
            self.red_seen += 1;
            let id = rec.get("task_id").and_then(|v| v.as_str()).unwrap_or("");
            let status = rec.get("status").and_then(|v| v.as_str()).unwrap_or("done");
            let summary = rec.get("summary").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(t) = self.plan.iter_mut().find(|t| t.id == id) {
                if !loopctl::is_terminal_status(&t.status) {
                    t.status = status.to_string();
                    t.result = summary.chars().take(1500).collect();
                    t.updated_at = now_iso();
                }
            }
        }
    }

    /// 操作员点「开始自动编排」：校验前置条件 → 激活循环 → 下发第 1 轮。
    /// 首轮优先用现成待办/上次分析建议（不再调 LLM）；两者都没有才调 LLM 做初始规划。
    fn loop_begin(&mut self, ctx: &egui::Context) {
        if self.loop_active {
            return;
        }
        if self.loop_goal.trim().is_empty() {
            self.loop_status = "请先填写目标（循环要达成的结果）".into();
            return;
        }
        let (has_scope, engagement) = {
            let st = self.shared.lock().unwrap();
            (st.signed_scope.is_some(), st.scope_engagement.clone())
        };
        if !has_scope {
            self.loop_status = "未签发 scope：先在「Scope 授权」完成人工确认签发".into();
            return;
        }
        if !self.cfg.llm.model.trim().is_empty() && self.cfg.llm.base_url.trim().is_empty() {
            self.loop_status = "模型未配置：先在「模型与设置」填写 base_url / model".into();
            return;
        }
        if self.cfg.loop_cfg.token_budget == 0 {
            self.cfg.loop_cfg.token_budget = 30000;
        }
        let _ = self.cfg.save();

        self.loop_active = true;
        self.loop_planning = false;
        self.loop_round = 0;
        self.loop_round_ids.clear();
        self.loop_dispatched_total = 0;
        self.loop_tokens_used = 0;
        self.loop_log.clear();
        self.loop_wait_started = Instant::now();
        self.red_seen = self.shared.lock().unwrap().red_results.len();
        self.loop_status = "自动编排启动…".into();
        self.loop_note(format!("自动编排开始（engagement={}）：目标「{}」", engagement, self.loop_goal.trim()));
        let _ = self.audit.append(
            "loop_started",
            serde_json::json!({"goal": self.loop_goal, "engagement": engagement}),
        );

        // 首轮：优先现有待办；否则用「情报与目标」里已有的分析建议；都不消耗额外 token
        if !self.plan.iter().any(|t| t.status == "pending") {
            if let Some(a) = self.analysis.clone() {
                let mut tasks = a.to_tasks(self.plan_seq);
                self.plan_seq += tasks.len();
                self.plan.append(&mut tasks);
                self.loop_note("首轮使用「情报与目标」里已有的分析建议（未额外调用 LLM）".into());
            }
        }
        if self.plan.iter().any(|t| t.status == "pending") {
            self.loop_dispatch_next(ctx);
        } else {
            self.loop_note("没有现成任务：调用 LLM 做初始规划（round 0）".into());
            self.loop_request_plan(ctx);
        }
    }

    /// 从计划里取 pending 任务下发为下一轮（受每轮上限与总任务上限约束）。
    fn loop_dispatch_next(&mut self, ctx: &egui::Context) {
        let per_round = self.cfg.loop_cfg.max_tasks_per_round.max(1);
        let total_left = self.cfg.loop_cfg.max_tasks_total.saturating_sub(self.loop_dispatched_total);
        let cap = per_round.min(total_left);
        if cap == 0 {
            self.loop_stop("达到总任务上限");
            return;
        }
        let ids: Vec<String> = self
            .plan
            .iter()
            .filter(|t| t.status == "pending")
            .take(cap)
            .map(|t| t.id.clone())
            .collect();
        if ids.is_empty() {
            self.loop_stop("没有可下发的待办任务");
            return;
        }
        let (red_queued, launched, blocked) = self.dispatch_task_ids(ctx, &ids);
        self.loop_round += 1;
        self.loop_dispatched_total += ids.len();
        self.loop_round_ids = ids.clone();
        self.loop_wait_started = Instant::now();
        self.loop_status = format!(
            "第 {} 轮：等待 {}/{} 个任务回传（红队排队 {}，蓝队/动态分析 {}，被拦 {}）",
            self.loop_round, ids.len(), cap, red_queued, launched, blocked
        );
        self.plan_msg = self.loop_status.clone();
        self.loop_note(format!("第 {} 轮下发 {} 个任务：{}", self.loop_round, ids.len(), ids.join(",")));
        ctx.request_repaint();
    }

    /// 请求 LLM 根据「目标 + 已执行任务结果摘要 + RAG 知识片段」给出下一轮任务或达成判定。
    fn loop_request_plan(&mut self, ctx: &egui::Context) {
        let permitted: Vec<String> = {
            let st = self.shared.lock().unwrap();
            st.signed_scope
                .as_ref()
                .and_then(|s| s.pointer("/permitted_actions"))
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default()
        };
        let lead_ctx = self.guard_ctx();
        let executed: Vec<plan::ExecutedSummary> = self
            .plan
            .iter()
            .filter(|t| loopctl::is_terminal_status(&t.status))
            .map(|t| plan::ExecutedSummary {
                id: t.id.clone(),
                agent: t.agent.as_str().to_string(),
                action: t.action.clone(),
                status: t.status.clone(),
                result: t.result.clone(),
            })
            .collect();
        let executed_ids: Vec<String> = executed.iter().map(|e| e.id.clone()).collect();

        // RAG 检索：查询 = 目标 + 最近若干条结果的摘要（只取尾部，控制检索输入长度）
        let recent: String = executed
            .iter()
            .rev()
            .take(6)
            .map(|e| format!("{} {} {} {}", e.agent, e.action, e.status, e.result))
            .collect::<Vec<_>>()
            .join(" ");
        let query = format!(
            "{} {} {}",
            self.loop_goal.trim(),
            if self.loop_round == 0 { self.intel.chars().take(600).collect::<String>() } else { String::new() },
            recent.chars().take(1200).collect::<String>()
        );
        let (knowledge, knowledge_refs) = self.retrieve_knowledge(&query);
        if !knowledge.is_empty() {
            self.loop_note(format!(
                "注入知识片段 {} 条（{}）",
                knowledge.len(),
                knowledge.iter().map(|k| k.label.clone()).collect::<Vec<_>>().join(",")
            ));
        }

        let left = self.cfg.loop_cfg.token_budget.saturating_sub(self.loop_tokens_used);
        let user = plan::build_loop_prompt(
            self.loop_goal.trim(),
            &self.intel,
            self.loop_round,
            self.cfg.loop_cfg.max_rounds,
            left,
            &permitted,
            &executed,
            &knowledge,
            self.cfg.llm.max_result_chars,
            3500,
        );
        let cfg = self.cfg.llm.clone();
        let tx = self.tx.clone();
        self.loop_planning = true;
        self.loop_status = format!("第 {} 轮：LLM 分析结果摘要中…（剩余预算 {} tokens）", self.loop_round, left);
        let ctx2 = ctx.clone();
        let gctx = GuardCtx {
            executed_ids,
            knowledge_refs,
            scope: lead_ctx.scope,
            permitted,
        };
        std::thread::spawn(move || {
            let (r, tokens) = match llm::chat_json_with_repair::<plan::LoopDecision, _>(
                &cfg,
                plan::LOOP_SYSTEM_PROMPT,
                &user,
                plan::LOOP_REPAIR_PROMPT,
                |v| {
                    serde_json::from_value::<plan::LoopDecision>(v.clone())
                        .map_err(|e| format!("schema 不匹配：{}", e))
                },
            ) {
                Ok(pair) => (Ok(pair.0), pair.1),
                Err(e) => (Err(e), 0),
            };
            let _ = tx.send(Bg::LoopPlanned(r, tokens, gctx));
            ctx2.request_repaint();
        });
    }

    /// 当前轮的所有任务都已到终态（或等待超时）→ 决定继续/停止。
    fn loop_after_round(&mut self, ctx: &egui::Context, round_ids: &[String]) {
        self.loop_round_ids.clear();
        // 硬上限
        if self.loop_round >= self.cfg.loop_cfg.max_rounds {
            self.loop_stop("达到最大轮次");
            return;
        }
        if self.loop_dispatched_total >= self.cfg.loop_cfg.max_tasks_total {
            self.loop_stop("达到总任务上限");
            return;
        }
        if self.cfg.loop_cfg.token_budget > 0 && self.loop_tokens_used >= self.cfg.loop_cfg.token_budget {
            self.loop_stop("token 预算用尽");
            return;
        }
        let any_done = round_ids.iter().any(|id| {
            self.plan
                .iter()
                .find(|t| &t.id == id)
                .map(|t| t.status == "done")
                .unwrap_or(false)
        });
        if !any_done {
            self.loop_stop("本轮没有任何任务成功执行（全部 blocked/failed/超时），等待人工检查后再启动");
            return;
        }
        self.loop_request_plan(ctx);
    }

    fn loop_tick(&mut self, ctx: &egui::Context) {
        if !self.loop_active {
            return;
        }
        if self.loop_planning {
            ctx.request_repaint_after(Duration::from_millis(600));
            return;
        }
        if self.loop_round_ids.is_empty() {
            return;
        }
        let ids = self.loop_round_ids.clone();
        let pending = ids.iter().any(|id| {
            self.plan
                .iter()
                .find(|t| &t.id == id)
                .map(|t| !loopctl::is_terminal_status(&t.status))
                .unwrap_or(false)
        });
        if pending {
            let timeout = self.cfg.loop_cfg.wait_timeout_s.max(5);
            if self.loop_wait_started.elapsed() > Duration::from_secs(timeout) {
                for id in &ids {
                    if let Some(t) = self.plan.iter_mut().find(|t| &t.id == id) {
                        if !loopctl::is_terminal_status(&t.status) {
                            t.status = "failed".into();
                            t.result = format!("等待回传超时（{}s）", timeout);
                            t.updated_at = now_iso();
                        }
                    }
                }
                self.loop_note("本轮等待回传超时：未完成任务记为 failed".into());
            } else {
                ctx.request_repaint_after(Duration::from_millis(800));
                return;
            }
        }
        self.loop_after_round(ctx, &ids);
    }

    fn save_plan(&mut self) {
        let eng = self.draft_from_fields().engagement_id;
        let path = data_dir().join("plans").join(format!("{}.json", sanitize(&eng)));
        let _ = std::fs::create_dir_all(path.parent().unwrap());
        match serde_json::to_string_pretty(&self.plan) {
            Ok(s) => match std::fs::write(&path, s) {
                Ok(_) => self.plan_msg = format!("计划已保存：{}", path.display()),
                Err(e) => self.plan_msg = format!("保存失败：{}", e),
            },
            Err(e) => self.plan_msg = format!("序列化失败：{}", e),
        }
    }

    fn load_plan(&mut self) {
        let eng = self.draft_from_fields().engagement_id;
        let path = data_dir().join("plans").join(format!("{}.json", sanitize(&eng)));
        match std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str::<Vec<PlanTask>>(&s).ok()) {
            Some(mut p) => {
                self.plan_seq = p.len() + 1;
                self.plan.append(&mut p);
                self.plan_msg = format!("已加载 {}", path.display());
            }
            None => self.plan_msg = format!("没有可用计划：{}", path.display()),
        }
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split(|c| c == ',' || c == '\n' || c == ';' || c == '，')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '_' }).collect()
}

fn compact_result(v: &Value) -> String {
    let inner = v.get("result").unwrap_or(v);
    let s = serde_json::to_string(inner).unwrap_or_else(|_| inner.to_string());
    if s.chars().count() > 1500 {
        s.chars().take(1500).collect::<String>() + "…"
    } else {
        s
    }
}

fn setup_fonts(ctx: &egui::Context) {
    for path in [
        "C:/Windows/Fonts/Deng.ttf",
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simsun.ttc",
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert("cjk".into(), egui::FontData::from_owned(bytes).into());
            for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().push("cjk".into());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_bg(ctx);
        self.poll_running(ctx);
        self.merge_red_results();
        self.loop_tick(ctx);

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("oakridge");
                ui.separator();
                ui.label("编排层（只做分析与任务编排，不下场执行）");
                ui.separator();
                ui.label(&self.server_msg);
            });
            let (eng, issued) = {
                let st = self.shared.lock().unwrap();
                (st.scope_engagement.clone(), st.scope_issued_at.clone())
            };
            if !eng.is_empty() {
                ui.colored_label(
                    egui::Color32::from_rgb(120, 200, 150),
                    format!("当前已签发 scope：{} @ {}", eng, issued),
                );
            } else {
                ui.colored_label(egui::Color32::from_rgb(200, 160, 90), "尚未签发 scope（红队任务无法下发）");
            }
        });

        egui::SidePanel::left("nav").resizable(false).default_width(150.0).show(ctx, |ui| {
            ui.add_space(8.0);
            for (tab, name) in [
                (Tab::Settings, "模型与设置"),
                (Tab::Intel, "情报与目标"),
                (Tab::Plan, "任务编排"),
                (Tab::Scope, "Key 与 Scope 签发"),
                (Tab::Agents, "Agents 状态"),
                (Tab::Audit, "审计"),
            ] {
                if ui.selectable_label(self.tab == tab, name).clicked() {
                    self.tab = tab;
                }
            }
            ui.add_space(12.0);
            ui.small("令牌消耗控制");
            ui.small("· 无历史累积（system+user 单轮）");
            ui.small("· 情报/结果按上限截断");
            ui.small("· 相同情报复用上次分析");
            ui.small("· 自动循环只传结果摘要并去重");
            ui.small("· 轮次/任务数/token 预算硬上限");
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            match self.tab {
                Tab::Settings => self.ui_settings(ui),
                Tab::Intel => self.ui_intel(ui, ctx),
                Tab::Plan => self.ui_plan(ui, ctx),
                Tab::Scope => self.ui_scope(ui),
                Tab::Agents => self.ui_agents(ui),
                Tab::Audit => self.ui_audit(ui),
            }
        });

        self.scope_confirm_window(ctx);
    }
}

impl App {
    fn ui_settings(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("模型（OpenAI 兼容 API）");
            ui.horizontal(|ui| {
                if ui.button("llama.cpp（:8080/v1）").clicked() {
                    self.cfg.llm.base_url = "http://127.0.0.1:8080/v1".into();
                }
                if ui.button("Ollama（:11434/v1）").clicked() {
                    self.cfg.llm.base_url = "http://127.0.0.1:11434/v1".into();
                }
                if ui.button("OpenAI（api.openai.com/v1）").clicked() {
                    self.cfg.llm.base_url = "https://api.openai.com/v1".into();
                }
            });
            egui::Grid::new("llm_grid").num_columns(2).show(ui, |ui| {
                ui.label("base_url");
                ui.text_edit_singleline(&mut self.cfg.llm.base_url);
                ui.end_row();
                ui.label("api_key");
                ui.add(egui::TextEdit::singleline(&mut self.cfg.llm.api_key).password(true));
                ui.end_row();
                ui.label("model");
                egui::ComboBox::from_id_salt("model_combo")
                    .selected_text(if self.cfg.llm.model.is_empty() { "（点击右侧刷新或手填）" } else { &self.cfg.llm.model })
                    .show_ui(ui, |ui| {
                        for m in &self.models {
                            ui.selectable_value(&mut self.cfg.llm.model, m.clone(), m);
                        }
                    });
                ui.end_row();
                ui.label("");
                ui.horizontal(|ui| {
                    if ui.add_enabled(!self.busy_llm, egui::Button::new("刷新模型列表")).clicked() {
                        self.busy_llm = true;
                        let cfg = self.cfg.llm.clone();
                        let tx = self.tx.clone();
                        std::thread::spawn(move || {
                            let _ = tx.send(Bg::Models(llm::list_models(&cfg)));
                        });
                    }
                    if !self.llm_msg.is_empty() {
                        ui.label(&self.llm_msg);
                    }
                });
                ui.end_row();
                ui.label("temperature");
                ui.add(egui::Slider::new(&mut self.cfg.llm.temperature, 0.0..=1.5));
                ui.end_row();
                ui.label("max_tokens（回复上限）");
                ui.add(egui::DragValue::new(&mut self.cfg.llm.max_tokens).range(128..=8192));
                ui.end_row();
                ui.label("timeout_s");
                ui.add(egui::DragValue::new(&mut self.cfg.llm.timeout_seconds).range(10..=600));
                ui.end_row();
                ui.label("max_intel_chars（情报截断）");
                ui.add(egui::DragValue::new(&mut self.cfg.llm.max_intel_chars).range(500..=32000));
                ui.end_row();
                ui.label("max_result_chars（结果截断）");
                ui.add(egui::DragValue::new(&mut self.cfg.llm.max_result_chars).range(200..=4000));
                ui.end_row();
            });

            ui.separator();
            ui.heading("Agents 端点");
            egui::Grid::new("ep_grid").num_columns(5).show(ui, |ui| {
                ui.label("agent");
                ui.label("启用");
                ui.label("base_url");
                ui.label("token / 预共享密钥");
                ui.label("强制加密");
                ui.end_row();
                for (name, ep) in [
                    ("pts-console", &mut self.cfg.pts_console),
                    ("bluebox", &mut self.cfg.bluebox),
                    ("memdebug", &mut self.cfg.memdebug),
                ] {
                    ui.label(name);
                    ui.checkbox(&mut ep.enabled, "");
                    ui.text_edit_singleline(&mut ep.base_url);
                    ui.add(egui::TextEdit::singleline(&mut ep.token).password(true).desired_width(220.0));
                    ui.checkbox(&mut ep.force_encrypt, "");
                    ui.end_row();
                }
            });
            ui.small("非本机（白名单主机）的 bluebox 请求一律走 AES-256-GCM + HMAC-SHA256 信封，与「强制加密」无关。");

            ui.separator();
            ui.heading("RAG 向量知识库（红队/蓝队方法论语料，防幻觉）");
            ui.label("本地哈希嵌入（不调 embedding API，零 token 成本）；检索到的方法论片段以 [K1]..[Kn] 注入提示词，并由防幻觉校验核对引用/目标/动作。");
            ui.checkbox(&mut self.cfg.rag.enabled, "启用 RAG 知识注入");
            let (total, red, blue, shared) = self.kb.stats();
            ui.small(format!(
                "语料：共 {} 块（红队 {} / 蓝队 {} / 共享 {}） · 维度 {} · 状态：{}",
                total, red, blue, shared, self.kb.dims,
                if self.kb_status.is_empty() { "—" } else { self.kb_status.as_str() }
            ));
            egui::Grid::new("rag_grid").num_columns(2).show(ui, |ui| {
                ui.label("top_k（每次注入片段数）");
                ui.add(egui::DragValue::new(&mut self.cfg.rag.top_k).range(0..=8));
                ui.end_row();
                ui.label("max_snippet_chars（每片段字符上限）");
                ui.add(egui::DragValue::new(&mut self.cfg.rag.max_snippet_chars).range(60..=800));
                ui.end_row();
                ui.label("min_score（最低相似度）");
                ui.add(egui::Slider::new(&mut self.cfg.rag.min_score, 0.0..=0.6));
                ui.end_row();
                ui.label("额外语料目录（可留空，data/kb 始终生效）");
                ui.text_edit_singleline(&mut self.cfg.rag.kb_dir);
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("重建知识索引").clicked() {
                    self.kb = rag::KnowledgeBase::rebuild(&self.cfg.rag);
                    self.kb_status = self.kb.status.clone();
                }
                if ui.button("重新载入知识库").clicked() {
                    self.kb = rag::KnowledgeBase::load(&self.cfg.rag);
                    self.kb_status = self.kb.status.clone();
                }
                ui.small("新增/修改 data/kb/**/*.md 后点「重建知识索引」；语料 hash 变化会自动重建。");
            });

            ui.separator();
            ui.heading("路径与本地接口");
            egui::Grid::new("path_grid").num_columns(2).show(ui, |ui| {
                ui.label("pts-console 目录");
                ui.text_edit_singleline(&mut self.cfg.paths.pts_console_dir);
                ui.end_row();
                ui.label("scope 签名密钥");
                ui.text_edit_singleline(&mut self.cfg.paths.scope_key);
                ui.end_row();
                ui.label("scope key_id");
                ui.text_edit_singleline(&mut self.cfg.paths.scope_key_id);
                ui.end_row();
                ui.label("bluebox 目录");
                ui.text_edit_singleline(&mut self.cfg.paths.bluebox_dir);
                ui.end_row();
                ui.label("memdebug 目录");
                ui.text_edit_singleline(&mut self.cfg.paths.memdebug_dir);
                ui.end_row();
                ui.label("本地接口 bind");
                ui.text_edit_singleline(&mut self.cfg.local_api.bind);
                ui.end_row();
                ui.label("本地接口 port");
                ui.add(egui::DragValue::new(&mut self.cfg.local_api.port).range(1..=65535));
                ui.end_row();
                ui.label("本地接口 token");
                ui.add(egui::TextEdit::singleline(&mut self.cfg.local_api.token).desired_width(420.0));
                ui.end_row();
            });
            ui.small("修改 bind/port/token 需保存后重启 oakridge 生效。oakridge_endpoint.json 会写到 data/ 供 PTS-Console 引用。");
            ui.horizontal(|ui| {
                if ui.button("保存配置").clicked() {
                    match self.cfg.save() {
                        Ok(_) => self.llm_msg = "配置已保存".into(),
                        Err(e) => self.llm_msg = format!("保存失败：{}", e),
                    }
                }
            });
        });
    }

    fn ui_intel(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("情报与目标分析");
        ui.label("输入授权范围内的情报（日志摘要、资产清单、发现线索等），由 LLM 输出评估与三端任务建议。");
        ui.horizontal(|ui| {
            ui.label("目标（逗号/换行分隔）");
            ui.text_edit_singleline(&mut self.targets_text);
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.intel)
                .desired_rows(7)
                .desired_width(f32::INFINITY)
                .hint_text("粘贴情报…（超过 max_intel_chars 的部分在送模型前会截断）"),
        );
        let (_, est) = self.prompt_preview();
        ui.horizontal(|ui| {
            ui.label(format!(
                "预估输入 ≈ {} tokens，回复上限 {} tokens",
                est, self.cfg.llm.max_tokens
            ));
            let cached = self.analysis.is_some() && self.last_intel_hash == self.intel_hash();
            if cached {
                ui.colored_label(egui::Color32::from_rgb(120, 200, 150), "情报未变化：将复用上次分析，不消耗 token");
            }
        });
        ui.horizontal(|ui| {
            let btn = ui.add_enabled(!self.busy_llm, egui::Button::new("分析（调用 LLM）"));
            if btn.clicked() {
                let hash = self.intel_hash();
                if self.analysis.is_some() && self.last_intel_hash == hash {
                    self.analysis_msg = "情报未变化，复用上次分析结果".into();
                } else {
                    let d = self.draft_from_fields();
                    // RAG：用情报与目标检索红/蓝队知识片段
                    let query = format!("{} {}", self.targets().join(" "), self.intel.chars().take(1200).collect::<String>());
                    let (knowledge, knowledge_refs) = self.retrieve_knowledge(&query);
                    self.last_knowledge_refs = knowledge_refs;
                    if !knowledge.is_empty() {
                        self.analysis_msg = format!("已注入知识片段 {} 条", knowledge.len());
                    }
                    let user = plan::build_analyze_prompt(
                        &self.intel,
                        &self.targets(),
                        &d.engagement_id,
                        &d.permitted_actions,
                        &d.requires_approval,
                        self.cfg.llm.max_intel_chars,
                        &knowledge,
                    );
                    let cfg = self.cfg.llm.clone();
                    let tx = self.tx.clone();
                    self.busy_llm = true;
                    self.analysis_msg = "分析中…".into();
                    let ctx2 = ctx.clone();
                    std::thread::spawn(move || {
                        let res = llm::chat_json_with_repair::<Analysis, _>(
                            &cfg,
                            plan::SYSTEM_PROMPT,
                            &user,
                            plan::ANALYZE_REPAIR_PROMPT,
                            |v| {
                                // 半结构化：缺字段用默认值补齐，不因为一个字段类型不对就整份丢弃
                                let text = serde_json::to_string(v).unwrap_or_default();
                                serde_json::from_str::<Analysis>(&text)
                                    .map_err(|e| format!("schema 不匹配：{}", e))
                            },
                        )
                        .map(|(a, _)| a)
                        .or_else(|e| {
                            // 两次都不是合法 JSON 时退化为纯文本评估（不显示任何建议任务，避免幻觉进计划）
                            let fallback = Analysis {
                                assessment: format!("（模型输出无法解析为 JSON：{}）", e),
                                ..Default::default()
                            };
                            Ok::<Analysis, String>(fallback)
                        });
                        let _ = tx.send(Bg::Analyzed(res, hash));
                        ctx2.request_repaint();
                    });
                }
            }
            if !self.analysis_msg.is_empty() {
                ui.label(&self.analysis_msg);
            }
        });

        if let Some(a) = self.analysis.clone() {
            ui.separator();
            ui.heading("评估");
            ui.label(&a.assessment);
            if !a.assets.is_empty() {
                ui.heading("资产");
                for x in &a.assets {
                    ui.label(format!("[{}] {} — {}", x.kind, x.value, x.notes));
                }
            }
            if !a.hypotheses.is_empty() {
                ui.heading("假设");
                for h in &a.hypotheses {
                    ui.label(format!("({}) {} — {}", h.confidence, h.title, h.basis));
                }
            }
            if !a.constraints.is_empty() {
                ui.heading("约束");
                for c in &a.constraints {
                    ui.label(format!("· {}", c));
                }
            }
            if !a.recommended_tasks.is_empty() {
                ui.heading("建议任务");
                let mut add_all = false;
                ui.horizontal(|ui| {
                    if ui.button("全部加入计划").clicked() {
                        add_all = true;
                    }
                });
                if add_all {
                    let (n, rep) = self.add_recommended_tasks(&a.recommended_tasks);
                    self.analysis_msg = if rep.has_findings() {
                        format!("已加入 {} 条任务；防幻觉校验：{}", n, rep.summary())
                    } else {
                        format!("已加入 {} 条任务到计划", n)
                    };
                }
                egui::Grid::new("rec_grid").num_columns(5).striped(true).show(ui, |ui| {
                    ui.label("agent");
                    ui.label("action");
                    ui.label("title");
                    ui.label("targets");
                    ui.label("");
                    ui.end_row();
                    for (i, r) in a.recommended_tasks.iter().enumerate() {
                        ui.label(&r.agent);
                        ui.label(&r.action);
                        ui.label(&r.title);
                        ui.label(r.targets.join(","));
                        if ui.button("加入").clicked() {
                            let (n, rep) = self.add_recommended_tasks(std::slice::from_ref(r));
                            self.analysis_msg = if rep.has_findings() {
                                format!("第 {} 条：加入 {} 条；防幻觉校验：{}", i + 1, n, rep.summary())
                            } else if n == 0 {
                                format!("第 {} 条：未加入（未知 agent 或未通过校验）", i + 1)
                            } else {
                                format!("已加入第 {} 条建议任务", i + 1)
                            };
                        }
                        ui.end_row();
                    }
                });
            }
        }
    }

    fn ui_plan(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("任务编排");
        ui.label("任务只会被下发到三个执行 agent；oakridge 自身不执行任何目标操作。下发前必须已有已签发 scope。");
        ui.horizontal(|ui| {
            if ui.button("新增红队任务").clicked() {
                let mut t = PlanTask::new(AgentKind::Red, self.plan_seq);
                self.plan_seq += 1;
                t.action = "active_scan".into();
                self.plan.push(t);
                self.sync_red_tasks();
            }
            if ui.button("新增蓝队任务").clicked() {
                let mut t = PlanTask::new(AgentKind::Blue, self.plan_seq);
                self.plan_seq += 1;
                t.action = "status".into();
                self.plan.push(t);
            }
            if ui.button("新增动态分析任务").clicked() {
                let mut t = PlanTask::new(AgentKind::Memdebug, self.plan_seq);
                self.plan_seq += 1;
                t.action = "dynamic_analyze".into();
                self.plan.push(t);
            }
            if ui.button("保存计划").clicked() {
                self.save_plan();
            }
            if ui.button("加载计划").clicked() {
                self.load_plan();
            }
            if ui.button("清空").clicked() {
                self.plan.clear();
                self.sync_red_tasks();
            }
        });
        ui.horizontal(|ui| {
            let can = self.shared.lock().unwrap().signed_scope.is_some();
            if ui.add_enabled(can, egui::Button::new("下发全部待办（pending/failed）")).clicked() {
                self.dispatch_pending(ctx);
            }
            if !can {
                ui.colored_label(egui::Color32::from_rgb(200, 160, 90), "需先在「Scope 授权」完成人工确认签发");
            }
            if !self.plan_msg.is_empty() {
                ui.label(&self.plan_msg);
            }
        });
        ui.separator();
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("自动编排循环：下发 → 行动 → 回传 → 再分析 → 再下发 … 直至目标达成");
            ui.label("每轮结束后把「已执行任务的结果摘要」（截断 + 去重）送回 LLM，由它评估进展并给出下一轮任务或判定达成。");
            ui.horizontal(|ui| {
                ui.label("目标");
                ui.add(
                    egui::TextEdit::singleline(&mut self.loop_goal)
                        .desired_width(640.0)
                        .hint_text("例如：完成授权范围内的暴露面评估，给出可利用项与蓝队检测建议"),
                );
            });
            ui.horizontal(|ui| {
                ui.label("最大轮次");
                ui.add(egui::DragValue::new(&mut self.cfg.loop_cfg.max_rounds).range(1..=50));
                ui.label("每轮最多任务");
                ui.add(egui::DragValue::new(&mut self.cfg.loop_cfg.max_tasks_per_round).range(1..=8));
                ui.label("总任务上限");
                ui.add(egui::DragValue::new(&mut self.cfg.loop_cfg.max_tasks_total).range(1..=200));
                ui.label("token 预算");
                ui.add(egui::DragValue::new(&mut self.cfg.loop_cfg.token_budget).range(1000..=500000));
                ui.label("等待回传超时(s)");
                ui.add(egui::DragValue::new(&mut self.cfg.loop_cfg.wait_timeout_s).range(10..=3600));
            });
            ui.horizontal(|ui| {
                let can = self.shared.lock().unwrap().signed_scope.is_some();
                if ui
                    .add_enabled(!self.loop_active && can, egui::Button::new("开始自动编排"))
                    .clicked()
                {
                    self.loop_begin(ctx);
                }
                if ui.add_enabled(self.loop_active, egui::Button::new("停止循环")).clicked() {
                    self.loop_stop("操作员手动停止");
                }
                if !can {
                    ui.colored_label(egui::Color32::from_rgb(200, 160, 90), "需先在「Scope 授权」签发");
                }
                if self.loop_active {
                    ui.colored_label(egui::Color32::from_rgb(120, 200, 150), "循环运行中");
                }
                ui.label(format!(
                    "轮次 {}/{} · 已下发 {}/{} · tokens {}/{}",
                    self.loop_round,
                    self.cfg.loop_cfg.max_rounds,
                    self.loop_dispatched_total,
                    self.cfg.loop_cfg.max_tasks_total,
                    self.loop_tokens_used,
                    self.cfg.loop_cfg.token_budget
                ));
            });
            if !self.loop_status.is_empty() {
                ui.colored_label(egui::Color32::from_rgb(200, 180, 100), &self.loop_status);
            }
            if !self.loop_log.is_empty() {
                egui::ScrollArea::vertical().max_height(140.0).id_salt("loop_log").show(ui, |ui| {
                    for line in self.loop_log.iter().rev().take(60) {
                        ui.small(line);
                    }
                });
            }
        });
        ui.separator();
        let mut remove: Option<usize> = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (i, t) in self.plan.iter_mut().enumerate() {
                egui::CollapsingHeader::new(format!("[{}] {} — {}", t.id, t.status, if t.title.is_empty() { "(未命名)" } else { &t.title }))
                    .id_salt(format!("task_{}", t.id))
                    .show(ui, |ui| {
                        egui::Grid::new(format!("tg{}", t.id)).num_columns(2).show(ui, |ui| {
                            ui.label("agent");
                            egui::ComboBox::from_id_salt(format!("ag{}", t.id))
                                .selected_text(t.agent.label())
                                .show_ui(ui, |ui| {
                                    for k in AgentKind::all() {
                                        ui.selectable_value(&mut t.agent, k, k.label());
                                    }
                                });
                            ui.end_row();
                            ui.label("action");
                            ui.text_edit_singleline(&mut t.action);
                            ui.end_row();
                            ui.label("title");
                            ui.text_edit_singleline(&mut t.title);
                            ui.end_row();
                            ui.label("objective");
                            ui.text_edit_singleline(&mut t.objective);
                            ui.end_row();
                            ui.label("targets");
                            let mut s = t.targets.join(", ");
                            if ui.text_edit_singleline(&mut s).changed() {
                                t.targets = split_list(&s);
                            }
                            ui.end_row();
                            ui.label("params(JSON)");
                            let mut s = if t.params.is_null() { "{}".to_string() } else { t.params.to_string() };
                            if ui.text_edit_singleline(&mut s).changed() {
                                t.params = serde_json::from_str(&s).unwrap_or(Value::Null);
                            }
                            ui.end_row();
                            ui.label("rationale");
                            ui.text_edit_singleline(&mut t.rationale);
                            ui.end_row();
                            ui.label("status");
                            ui.label(format!("{} @ {}", t.status, t.updated_at));
                            ui.end_row();
                            ui.label("result");
                            ui.label(&t.result);
                            ui.end_row();
                        });
                        if ui.button("删除该任务").clicked() {
                            remove = Some(i);
                        }
                    });
            }
        });
        if let Some(i) = remove {
            self.plan.remove(i);
            self.sync_red_tasks();
        }
    }

    fn ui_scope(&mut self, ui: &mut egui::Ui) {
        ui.heading("Key 与 Scope 签发（人工确认后签发）");
        ui.label("本页统一管理：签名密钥（生成/读取）→ Scope 模板（显示/应用）→ Scope 字段 → 人工确认后签发。");
        egui::ScrollArea::vertical().show(ui, |ui| {
            // ---- 1) 签名密钥
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.heading("1) 签名密钥（HMAC-SHA256，256 位）");
                ui.label("密钥为 256 位随机数（64 个 hex 字符），与 pts-console 的 pts-scope-sign 同一格式、可互相使用；密钥不离开本机，不要提交到版本库。");
                egui::Grid::new("scope_key_grid").num_columns(2).show(ui, |ui| {
                    ui.label("密钥文件路径（相对 oakridge 目录或绝对路径）");
                    ui.text_edit_singleline(&mut self.cfg.paths.scope_key);
                    ui.end_row();
                    ui.label("key_id（写入 signature.key_id）");
                    ui.text_edit_singleline(&mut self.cfg.paths.scope_key_id);
                    ui.end_row();
                });
                let status = self.scope_key_status_text();
                ui.colored_label(egui::Color32::from_rgb(140, 180, 220), status);
                ui.horizontal(|ui| {
                    if ui.button("生成 256 位新密钥").clicked() {
                        self.generate_scope_key();
                    }
                    ui.checkbox(&mut self.scope_key_overwrite, "覆盖已有密钥（旧 scope 将无法再验签）");
                    if ui.button("刷新密钥状态").clicked() {
                        self.scope_key_msg = self.scope_key_status_text();
                    }
                });
                if !self.scope_key_msg.is_empty() {
                    ui.colored_label(egui::Color32::from_rgb(200, 180, 100), &self.scope_key_msg);
                }
            });

            ui.add_space(6.0);

            // ---- 2) Scope 模板
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.heading("2) Scope 模板（与 pts-scope-sign --template 同结构）");
                ui.label("模板展示全部字段与示例值（targets / excluded / permitted_actions / requires_approval / limits / autonomy）。可按书面授权修改模板文本后点「应用模板 JSON 到表单」。");
                egui::ScrollArea::vertical().max_height(260.0).id_salt("scope_template_scroll").show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.scope_template_json)
                            .code_editor()
                            .desired_rows(18)
                            .desired_width(f32::INFINITY),
                    );
                });
                ui.horizontal(|ui| {
                    if ui.button("用内置模板重置").clicked() {
                        self.load_scope_template();
                    }
                    if ui.button("应用模板 JSON 到表单").clicked() {
                        self.apply_template_json();
                    }
                });
            });

            ui.add_space(6.0);

            // ---- 3) Scope 字段
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.heading("3) Scope 字段（按书面授权填写）");
                egui::Grid::new("scope_grid").num_columns(2).show(ui, |ui| {
                    ui.label("engagement_id");
                    ui.text_edit_singleline(&mut self.scope.engagement_id);
                    ui.end_row();
                    ui.label("organization");
                    ui.text_edit_singleline(&mut self.scope.issued_by.organization);
                    ui.end_row();
                    ui.label("contact");
                    ui.text_edit_singleline(&mut self.scope.issued_by.contact);
                    ui.end_row();
                    ui.label("authorization_ref");
                    ui.text_edit_singleline(&mut self.scope.issued_by.authorization_ref);
                    ui.end_row();
                    ui.label("not_before");
                    ui.text_edit_singleline(&mut self.scope.not_before);
                    ui.end_row();
                    ui.label("not_after");
                    ui.text_edit_singleline(&mut self.scope.not_after);
                    ui.end_row();
                    ui.label("targets.cidrs");
                    ui.text_edit_multiline(&mut self.scope_cidrs);
                    ui.end_row();
                    ui.label("targets.domains");
                    ui.text_edit_multiline(&mut self.scope_domains);
                    ui.end_row();
                    ui.label("targets.urls");
                    ui.text_edit_multiline(&mut self.scope_urls);
                    ui.end_row();
                    ui.label("targets.cloud_accounts");
                    ui.text_edit_multiline(&mut self.scope_cloud);
                    ui.end_row();
                    ui.label("targets.mobile_base_stations");
                    ui.text_edit_multiline(&mut self.scope_mobile);
                    ui.end_row();
                    ui.label("targets.llm_endpoints");
                    ui.text_edit_multiline(&mut self.scope_llm);
                    ui.end_row();
                    ui.label("excluded.cidrs");
                    ui.text_edit_multiline(&mut self.scope_excl_cidrs);
                    ui.end_row();
                    ui.label("excluded.domains");
                    ui.text_edit_multiline(&mut self.scope_excl_domains);
                    ui.end_row();
                    ui.label("excluded.reason");
                    ui.text_edit_singleline(&mut self.scope.excluded.reason);
                    ui.end_row();
                    ui.label("permitted_actions");
                    ui.text_edit_multiline(&mut self.scope_permitted);
                    ui.end_row();
                    ui.label("requires_approval");
                    ui.text_edit_multiline(&mut self.scope_requires);
                    ui.end_row();
                    ui.label("limits.max_concurrency");
                    ui.add(egui::DragValue::new(&mut self.scope.limits.max_concurrency).range(1..=8));
                    ui.end_row();
                    ui.label("limits.max_requests_per_second");
                    ui.add(egui::DragValue::new(&mut self.scope.limits.max_requests_per_second).range(1..=100));
                    ui.end_row();
                    ui.label("limits.max_scan_duration_minutes");
                    ui.add(egui::DragValue::new(&mut self.scope.limits.max_scan_duration_minutes).range(1..=1440));
                    ui.end_row();
                    ui.label("autonomy.active_requires_approval");
                    ui.checkbox(&mut self.scope_active_requires_approval, "主动动作也需人工确认（收紧）");
                    ui.end_row();
                    ui.label("autonomy.max_autonomous_actions");
                    ui.add(egui::DragValue::new(&mut self.scope_max_autonomous_actions).range(0..=10000));
                    ui.end_row();
                });
            });

            ui.add_space(6.0);

            ui.horizontal(|ui| {
                if ui.button("提交人工确认签发…").clicked() {
                    match self.draft_from_fields().validate() {
                        Ok(_) => {
                            self.confirm_checked = false;
                            self.confirm_open = true;
                        }
                        Err(e) => self.scope_msg = format!("scope 校验失败：{}", e),
                    }
                }
                ui.small(format!("签名密钥：{}（key_id={}）", self.scope_key_path().display(), self.cfg.paths.scope_key_id));
            });
            if !self.scope_msg.is_empty() {
                ui.colored_label(egui::Color32::from_rgb(200, 180, 100), &self.scope_msg);
            }
            if !self.scope_signed_json.is_empty() {
                ui.add_space(4.0);
                ui.heading("4) 最近签发的 scope（预览）");
                egui::ScrollArea::vertical().max_height(220.0).id_salt("scope_signed_scroll").show(ui, |ui| {
                    ui.monospace(&self.scope_signed_json);
                });
            }
        });
    }

    fn scope_confirm_window(&mut self, ctx: &egui::Context) {
        if !self.confirm_open {
            return;
        }
        let mut open = self.confirm_open;
        let mut do_sign = false;
        let mut close = false;
        let draft = self.draft_from_fields();
        let summary = draft_summary(&draft);
        egui::Window::new("人工确认签发授权范围")
            .collapsible(false)
            .resizable(true)
            .default_width(640.0)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label("请核对以下内容与书面授权一致。签发后即为生效的授权范围；任何字段被改动都会导致验签失败。");
                ui.separator();
                ui.label(&summary);
                ui.separator();
                ui.label(format!("签名密钥：{}（key_id={}）", self.cfg.paths.scope_key, self.cfg.paths.scope_key_id));
                ui.checkbox(&mut self.confirm_checked, "我已人工核对授权书与以上范围，确认签发");
                ui.horizontal(|ui| {
                    ui.label("操作员");
                    ui.text_edit_singleline(&mut self.operator);
                });
                if ui
                    .add_enabled(self.confirm_checked && !self.operator.trim().is_empty(), egui::Button::new("确认签发"))
                    .clicked()
                {
                    do_sign = true;
                }
                if ui.button("取消").clicked() {
                    close = true;
                }
            });
        if do_sign {
            self.sign_scope_now();
            close = true;
        }
        self.confirm_open = open && !close;
    }

    fn sign_scope_now(&mut self) {
        let draft = self.draft_from_fields();
        let key_path = self.scope_key_path();
        let key = match scope::load_key(&key_path.to_string_lossy()) {
            Ok(k) => k,
            Err(e) => {
                self.scope_msg = format!("无法签发：{}", e);
                return;
            }
        };
        let signed = match draft.sign(&key, &self.cfg.paths.scope_key_id) {
            Ok(v) => v,
            Err(e) => {
                self.scope_msg = format!("签发失败：{}", e);
                return;
            }
        };
        if let Err(e) = scope::verify_signed_scope(&signed, &key) {
            self.scope_msg = format!("签发后验签失败：{}", e);
            return;
        }
        let path = data_dir()
            .join("scopes")
            .join(format!("{}.scope.json", sanitize(&draft.engagement_id)));
        let _ = std::fs::create_dir_all(path.parent().unwrap());
        match std::fs::write(&path, serde_json::to_string_pretty(&signed).unwrap_or_default()) {
            Ok(_) => {
                let issued_at = now_iso();
                let hash = scope::sha256_hex(serde_json::to_string(&signed).unwrap_or_default().as_bytes());
                {
                    let mut st = self.shared.lock().unwrap();
                    st.signed_scope = Some(signed.clone());
                    st.scope_engagement = draft.engagement_id.clone();
                    st.scope_issued_at = issued_at.clone();
                }
                let _ = self.audit.append(
                    "scope_issued",
                    serde_json::json!({
                        "engagement_id": draft.engagement_id,
                        "approved_by": self.operator,
                        "path": path.display().to_string(),
                        "scope_sha256": hash,
                        "issued_at": issued_at,
                    }),
                );
                self.scope_signed_json = serde_json::to_string_pretty(&signed).unwrap_or_default();
                self.scope_msg = format!("已人工确认并签发：{}", path.display());
            }
            Err(e) => self.scope_msg = format!("写入失败：{}", e),
        }
    }

    fn ui_agents(&mut self, ui: &mut egui::Ui) {
        ui.heading("Agents 状态");
        let eps = [("PTS-Console 红队", self.cfg.pts_console.clone()), ("Bluebox 蓝队", self.cfg.bluebox.clone()), ("MemDebug 动态分析", self.cfg.memdebug.clone())];
        let red_poll = self.shared.lock().unwrap().red_last_poll.clone();
        for (i, (name, ep)) in eps.iter().enumerate() {
            ui.group(|ui| {
                ui.heading(*name);
                ui.label(format!("端点：{}  启用：{}", ep.base_url, ep.enabled));
                if i == 0 {
                    let (eng, cnt) = {
                        let st = self.shared.lock().unwrap();
                        (st.scope_engagement.clone(), st.red_tasks.len())
                    };
                    ui.label(format!("oakridge 本地接口：{}（PTS-Console 从这里拉取授权任务与 scope 签名）", ep.base_url));
                    ui.label(format!("已登记红队任务：{} 条；最近拉取：{}", cnt, red_poll.clone().unwrap_or_else(|| "（尚无）".into())));
                    if !eng.is_empty() {
                        ui.label(format!("已签发 scope：{}", eng));
                    }
                } else {
                    if ui.button("健康检查").clicked() {
                        let ep2 = ep.clone();
                        let tx = self.tx.clone();
                        std::thread::spawn(move || {
                            let _ = tx.send(Bg::Health(i, bus::agent_health(&ep2)));
                        });
                    }
                    if !self.agent_msgs[i].is_empty() {
                        ui.label(&self.agent_msgs[i]);
                    }
                }
            });
        }
    }

    fn ui_audit(&mut self, ui: &mut egui::Ui) {
        ui.heading("审计链");
        ui.horizontal(|ui| {
            if ui.button("校验审计链").clicked() {
                let (ok, n, why) = self.audit.verify();
                self.audit_msg = if ok {
                    format!("审计链完整，共 {} 条记录", n)
                } else {
                    format!("审计链损坏：{}", why)
                };
            }
            if !self.audit_msg.is_empty() {
                ui.label(&self.audit_msg);
            }
        });
        ui.separator();
        let recs = self.audit.read_all();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for rec in recs.iter().rev().take(200) {
                let ts = rec.get("ts").and_then(|v| v.as_str()).unwrap_or("");
                let ev = rec.get("event").and_then(|v| v.as_str()).unwrap_or("");
                let detail = rec.get("detail").map(|d| d.to_string()).unwrap_or_default();
                ui.label(format!("{}  {}  {}", ts, ev, detail));
            }
        });
    }
}

fn draft_summary(d: &ScopeDraft) -> String {
    format!(
        "engagement_id: {}\n组织/授权书: {} / {} / {}\n时间窗: {} ~ {}\ntargets.cidrs: {}\ntargets.domains: {}\ntargets.urls: {}\ntargets.llm_endpoints: {}\nexcluded: cidrs={} domains={} reason={}\npermitted_actions: {}\nrequires_approval: {}\nlimits: 并发 {} / 速率 {}/s / 时长 {} 分钟",
        d.engagement_id,
        d.issued_by.organization,
        d.issued_by.contact,
        d.issued_by.authorization_ref,
        d.not_before,
        d.not_after,
        d.targets.cidrs.join(", "),
        d.targets.domains.join(", "),
        d.targets.urls.join(", "),
        d.targets.llm_endpoints.join(", "),
        d.excluded.cidrs.join(", "),
        d.excluded.domains.join(", "),
        d.excluded.reason,
        d.permitted_actions.join(", "),
        d.requires_approval.join(", "),
        d.limits.max_concurrency,
        d.limits.max_requests_per_second,
        d.limits.max_scan_duration_minutes,
    )
}

#[allow(dead_code)]
pub fn shared_guard(shared: &Shared) -> std::sync::MutexGuard<'_, bus::SharedState> {
    shared.lock().unwrap()
}
