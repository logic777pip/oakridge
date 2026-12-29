use eframe::egui;
use serde_json::Value;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::{Duration, Instant};

use crate::audit::AuditLog;
use crate::bus::{self, Shared};
use crate::config::Config;
use crate::llm;
use crate::plan::{self, AgentKind, Analysis, PlanTask};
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

enum Bg {
    Models(Result<Vec<String>, String>),
    Analyzed(Result<Analysis, String>, String),
    Dispatched(String, AgentKind, Result<Value, String>),
    Polled(String, AgentKind, Result<Value, String>),
    Health(usize, Result<Value, String>),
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
        d.targets.llm_endpoints = split_list(&self.scope_llm);
        d.excluded.cidrs = split_list(&self.scope_excl_cidrs);
        d.excluded.domains = split_list(&self.scope_excl_domains);
        d.permitted_actions = split_list(&self.scope_permitted);
        d.requires_approval = split_list(&self.scope_requires);
        d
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
        let est = llm::estimate_tokens(plan::SYSTEM_PROMPT) + llm::estimate_tokens(&user);
        (user, est)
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
        let (signed, engagement) = {
            let st = self.shared.lock().unwrap();
            (st.signed_scope.clone(), st.scope_engagement.clone())
        };
        let Some(signed_scope) = signed else {
            self.plan_msg = "未签发 scope：先在「Scope 授权」完成人工确认签发".into();
            return;
        };
        let permitted: Vec<String> = signed_scope
            .pointer("/permitted_actions")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let red_llm_ok = true;
        let mut red_queued = 0usize;
        let mut launched = 0usize;
        let mut blocked = 0usize;
        let ids: Vec<String> = self
            .plan
            .iter()
            .filter(|t| matches!(t.status.as_str(), "pending" | "failed"))
            .map(|t| t.id.clone())
            .collect();
        for id in ids {
            let Some(idx) = self.plan.iter().position(|t| t.id == id) else { continue };
            let t = self.plan[idx].clone();
            match t.agent {
                AgentKind::Red => {
                    if !permitted.contains(&t.action) || !red_llm_ok {
                        self.plan[idx].status = "blocked".into();
                        self.plan[idx].result = format!(
                            "动作 {} 不在已签发 scope 的 permitted_actions 内（或未授权模型端点）",
                            t.action
                        );
                        blocked += 1;
                        continue;
                    }
                    self.plan[idx].status = "queued".into();
                    self.plan[idx].updated_at = now_iso();
                    red_queued += 1;
                }
                AgentKind::Blue => {
                    if !self.cfg.bluebox.enabled {
                        self.plan_msg = "bluebox 端点未启用".into();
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
                        self.plan_msg = "memdebug 端点未启用".into();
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
        self.plan_msg = format!(
            "已下发：红队排队 {}（等 PTS-Console 拉取），蓝队/动态分析 {}，被 scope 拦下 {}",
            red_queued, launched, blocked
        );
        // 把红队任务同步到共享状态，供 pts-console 的本地接口拉取
        {
            let mut st = self.shared.lock().unwrap();
            st.red_tasks = self.plan.iter().filter(|t| t.agent == AgentKind::Red).cloned().collect();
        }
        ctx.request_repaint();
    }

    fn sync_red_tasks(&self) {
        let mut st = self.shared.lock().unwrap();
        st.red_tasks = self.plan.iter().filter(|t| t.agent == AgentKind::Red).cloned().collect();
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
                (Tab::Scope, "Scope 授权"),
                (Tab::Agents, "Agents 状态"),
                (Tab::Audit, "审计"),
            ] {
                if ui.selectable_label(self.tab == tab, name).clicked() {
                    self.tab = tab;
                }
            }
            ui.add_space(12.0);
            ui.small("令牌消耗控制");
            ui.small("· 只对单次显式操作调 LLM");
            ui.small("· 无历史累积（system+user）");
            ui.small("· 情报/结果按上限截断");
            ui.small("· 相同情报复用上次分析");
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
                    let user = plan::build_user_prompt(
                        &self.intel,
                        &self.targets(),
                        &d.engagement_id,
                        &d.permitted_actions,
                        &d.requires_approval,
                        self.cfg.llm.max_intel_chars,
                    );
                    let cfg = self.cfg.llm.clone();
                    let tx = self.tx.clone();
                    self.busy_llm = true;
                    self.analysis_msg = "分析中…".into();
                    let ctx2 = ctx.clone();
                    std::thread::spawn(move || {
                        let res = llm::chat(&cfg, plan::SYSTEM_PROMPT, &user).map(|text| {
                            llm::extract_json(&text)
                                .and_then(|v| serde_json::from_value::<Analysis>(v).ok())
                                .unwrap_or_else(|| {
                                    Analysis { assessment: text.clone(), ..Default::default() }
                                })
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
                    let mut tasks = a.to_tasks(self.plan_seq);
                    self.plan_seq += tasks.len();
                    let n = tasks.len();
                    self.plan.append(&mut tasks);
                    self.sync_red_tasks();
                    self.analysis_msg = format!("已加入 {} 条任务到计划", n);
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
                            if let Some(kind) = AgentKind::from_str(&r.agent) {
                                let mut t = PlanTask::new(kind, self.plan_seq);
                                self.plan_seq += 1;
                                t.title = r.title.clone();
                                t.objective = r.objective.clone();
                                t.action = r.action.clone();
                                t.targets = r.targets.clone();
                                t.params = r.params.clone();
                                t.rationale = r.rationale.clone();
                                t.expected = r.expected.clone();
                                self.plan.push(t);
                                self.sync_red_tasks();
                                self.analysis_msg = format!("已加入第 {} 条建议任务", i + 1);
                            } else {
                                self.analysis_msg = format!("未知 agent：{}", r.agent);
                            }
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
        ui.heading("Scope 授权（需人工确认后签发）");
        ui.label("oakridge 只负责起草 scope；签发必须由操作员在确认对话框中人工核对后完成，签名密钥读取本地 keys/operator.key。");
        egui::ScrollArea::vertical().show(ui, |ui| {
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
            });
            if ui.button("提交人工确认签发…").clicked() {
                match self.draft_from_fields().validate() {
                    Ok(_) => {
                        self.confirm_checked = false;
                        self.confirm_open = true;
                    }
                    Err(e) => self.scope_msg = format!("scope 校验失败：{}", e),
                }
            }
            if !self.scope_msg.is_empty() {
                ui.colored_label(egui::Color32::from_rgb(200, 180, 100), &self.scope_msg);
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
        let key = match scope::load_key(&self.cfg.paths.scope_key) {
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
