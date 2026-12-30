//! loopctl — 自动编排循环的纯决策逻辑（无 UI / 无网络，便于单测）。

use std::collections::HashSet;

use crate::plan::{AgentKind, PlanTask, RecommendedTask};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoopVerdict {
    Continue,
    Achieved,
    Blocked,
    MaxRounds,
    MaxTasks,
    BudgetExhausted,
}

impl LoopVerdict {
    pub fn is_stop(&self) -> bool {
        !matches!(self, LoopVerdict::Continue)
    }

    pub fn reason(&self) -> &'static str {
        match self {
            LoopVerdict::Continue => "继续",
            LoopVerdict::Achieved => "目标已达成",
            LoopVerdict::Blocked => "模型判断当前受阻（blocked）",
            LoopVerdict::MaxRounds => "达到最大轮次",
            LoopVerdict::MaxTasks => "达到总任务上限",
            LoopVerdict::BudgetExhausted => "token 预算用尽",
        }
    }
}

/// 根据 LLM 的决策与硬上限，决定循环是否继续、以什么原因停止。
/// 顺序：达成 > 受阻 > 预算 > 轮次 > 任务数。
pub fn evaluate(
    goal_achieved: bool,
    status: &str,
    round: usize,
    max_rounds: usize,
    dispatched_total: usize,
    max_tasks_total: usize,
    tokens_used: usize,
    token_budget: usize,
) -> LoopVerdict {
    if goal_achieved || status.eq_ignore_ascii_case("achieved") {
        return LoopVerdict::Achieved;
    }
    if status.eq_ignore_ascii_case("blocked") {
        return LoopVerdict::Blocked;
    }
    if token_budget > 0 && tokens_used >= token_budget {
        return LoopVerdict::BudgetExhausted;
    }
    if max_rounds > 0 && round >= max_rounds {
        return LoopVerdict::MaxRounds;
    }
    if max_tasks_total > 0 && dispatched_total >= max_tasks_total {
        return LoopVerdict::MaxTasks;
    }
    LoopVerdict::Continue
}

pub fn normalize_target(t: &str) -> String {
    t.trim().trim_end_matches('/').to_lowercase()
}

/// 去重键：agent + action + 规范化并排序后的 targets。
pub fn task_key(agent: AgentKind, action: &str, targets: &[String]) -> String {
    let mut ts: Vec<String> = targets.iter().map(|t| normalize_target(t)).filter(|t| !t.is_empty()).collect();
    ts.sort();
    ts.dedup();
    format!("{}|{}|{}", agent.as_str(), action.trim().to_lowercase(), ts.join(","))
}

/// 下一轮候选任务过滤：未知 agent / 空 action / 与已存在计划同 key（去重）的跳过；
/// 最多保留 `max_per_round` 条。
pub fn eligible_next_tasks(
    candidates: &[RecommendedTask],
    plan: &[PlanTask],
    max_per_round: usize,
) -> Vec<RecommendedTask> {
    let mut keys: HashSet<String> = plan
        .iter()
        .map(|t| task_key(t.agent, &t.action, &t.targets))
        .collect();
    let mut out = Vec::new();
    for r in candidates {
        if out.len() >= max_per_round.max(1) {
            break;
        }
        let Some(kind) = AgentKind::from_str(&r.agent) else { continue };
        if r.action.trim().is_empty() {
            continue;
        }
        let k = task_key(kind, &r.action, &r.targets);
        if keys.contains(&k) {
            continue;
        }
        keys.insert(k);
        out.push(r.clone());
    }
    out
}

pub fn is_terminal_status(s: &str) -> bool {
    matches!(s, "done" | "failed" | "blocked" | "timeout" | "cancelled")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn rt(agent: &str, action: &str, targets: &[&str]) -> RecommendedTask {
        RecommendedTask {
            agent: agent.into(),
            title: format!("{} {}", agent, action),
            objective: "obj".into(),
            action: action.into(),
            targets: targets.iter().map(|s| s.to_string()).collect(),
            params: Value::Null,
            rationale: String::new(),
            expected: String::new(),
            basis: Vec::new(),
        }
    }

    fn task(agent: AgentKind, n: usize, action: &str, targets: &[&str]) -> PlanTask {
        let mut t = PlanTask::new(agent, n);
        t.action = action.into();
        t.targets = targets.iter().map(|s| s.to_string()).collect();
        t
    }

    #[test]
    fn evaluate_precedence() {
        // 达成优先于一切
        assert_eq!(evaluate(true, "in_progress", 9, 5, 999, 20, 99999, 100), LoopVerdict::Achieved);
        assert_eq!(evaluate(false, "achieved", 1, 5, 1, 20, 0, 1000), LoopVerdict::Achieved);
        assert_eq!(evaluate(false, "blocked", 1, 5, 1, 20, 0, 1000), LoopVerdict::Blocked);
        assert_eq!(evaluate(false, "in_progress", 1, 5, 1, 20, 1000, 1000), LoopVerdict::BudgetExhausted);
        assert_eq!(evaluate(false, "in_progress", 5, 5, 1, 20, 0, 1000), LoopVerdict::MaxRounds);
        assert_eq!(evaluate(false, "in_progress", 1, 5, 20, 20, 0, 1000), LoopVerdict::MaxTasks);
        assert_eq!(evaluate(false, "in_progress", 1, 5, 1, 20, 0, 1000), LoopVerdict::Continue);
    }

    #[test]
    fn key_normalizes_targets() {
        let a = task_key(AgentKind::Red, " Active_Scan ", &["10.20.30.0/24/".into(), "App.Example.com".into()]);
        let b = task_key(AgentKind::Red, "active_scan", &["app.example.com".into(), "10.20.30.0/24".into()]);
        assert_eq!(a, b);
        assert_ne!(a, task_key(AgentKind::Blue, "active_scan", &["10.20.30.0/24".into(), "app.example.com".into()]));
    }

    #[test]
    fn eligible_dedups_against_plan_and_caps_per_round() {
        let plan = vec![task(AgentKind::Red, 1, "active_scan", &["10.20.30.0/24"])];
        let cands = vec![
            rt("red", "active_scan", &["10.20.30.0/24"]), // 与计划重复 → 跳过
            rt("red", "service_fingerprint", &["10.20.30.5"]),
            rt("red", "service_fingerprint", &["10.20.30.5"]), // 同轮重复 → 跳过
            rt("blue", "status", &[]),
            rt("memdebug", "dynamic_analyze", &["x.bin"]),
            rt("unknown-agent", "x", &[]), // 未知 agent → 跳过
            rt("blue", "", &[]),           // 空 action → 跳过
        ];
        let got = eligible_next_tasks(&cands, &plan, 2);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].action, "service_fingerprint");
        assert_eq!(got[1].action, "status");

        // 上限放宽后，应得到 3 条（去重 + 过滤未知 agent / 空 action）
        let got_all = eligible_next_tasks(&cands, &plan, 10);
        let actions: Vec<&str> = got_all.iter().map(|r| r.action.as_str()).collect();
        assert_eq!(actions, vec!["service_fingerprint", "status", "dynamic_analyze"]);
    }

    #[test]
    fn terminal_statuses() {
        for s in ["done", "failed", "blocked", "timeout", "cancelled"] {
            assert!(is_terminal_status(s), "{s}");
        }
        for s in ["pending", "dispatched", "queued", "running", "accepted", ""] {
            assert!(!is_terminal_status(s), "{s}");
        }
    }

    /// 端到端（纯逻辑）模拟：下发 → 回传 → 再分析 → 去重 → 下一轮 → 达成 → 停止。
    #[test]
    fn simulated_multi_round_loop_until_goal_achieved() {
        let mut plan: Vec<PlanTask> = Vec::new();
        let mut seq = 0usize;
        let mut tokens_used = 0usize;
        let mut round = 0usize;
        let mut dispatched_total = 0usize;
        let (max_rounds, max_per_round, max_total, budget) = (5usize, 2usize, 8usize, 5000usize);

        // 第 1 轮：初始任务（由「情报与目标」分析给出）
        for r in [
            rt("red", "active_scan", &["10.20.30.0/24"]),
            rt("red", "service_fingerprint", &["10.20.30.5"]),
            rt("red", "content_discovery", &["https://app.example.com/"]),
        ] {
            seq += 1;
            let mut t = task(AgentKind::from_str(&r.agent).unwrap(), seq, &r.action, &["x"]);
            t.targets = r.targets.clone();
            plan.push(t);
        }
        let round1 = eligible_next_tasks(
            &plan.iter().map(|t| rt(t.agent.as_str(), &t.action, &[t.targets[0].as_str()])).collect::<Vec<_>>(),
            &[],
            max_per_round,
        );
        assert_eq!(round1.len(), max_per_round, "首轮受每轮上限约束");
        round += 1;
        dispatched_total += round1.len();
        // 模拟执行完成
        for t in plan.iter_mut().take(max_per_round) {
            t.status = "done".into();
            t.result = "发现 22/443 开放".into();
        }
        tokens_used += 800; // 初始分析 + 摘要

        // 第 2 轮：LLM 返回「重复任务 + 两个新任务」→ 去重后只下发新任务
        let decision = (
            false,
            "in_progress",
            vec![
                rt("red", "active_scan", &["10.20.30.0/24"]),          // 重复 → 过滤
                rt("blue", "extract_payload", &["C:/tmp/sample.bin"]),   // 新
                rt("memdebug", "dynamic_analyze", &["C:/tmp/sample.bin"]), // 新
                rt("blue", "status", &[]),                               // 超每轮上限 → 截断
            ],
        );
        let verdict = evaluate(decision.0, decision.1, round, max_rounds, dispatched_total, max_total, tokens_used, budget);
        assert_eq!(verdict, LoopVerdict::Continue);
        let next = eligible_next_tasks(&decision.2, &plan, max_per_round);
        assert_eq!(next.len(), 2);
        for r in &next {
            seq += 1;
            let kind = AgentKind::from_str(&r.agent).unwrap();
            let mut t = PlanTask::new(kind, seq);
            t.action = r.action.clone();
            t.targets = r.targets.clone();
            plan.push(t);
        }
        round += 1;
        dispatched_total += next.len();
        // 模拟：blue extract_payload done，memdebug 超时 failed
        let start = plan.len() - 2;
        plan[start].status = "done".into();
        plan[start].result = "vault 写入，sha256=abc".into();
        plan[start + 1].status = "failed".into();
        plan[start + 1].result = "等待回传超时".into();
        tokens_used += 1300;

        // 第 3 轮：LLM 判定目标达成
        let verdict = evaluate(true, "achieved", round, max_rounds, dispatched_total, max_total, tokens_used, budget);
        assert_eq!(verdict, LoopVerdict::Achieved);
        assert!(verdict.is_stop());

        // 预算闸门：继续跑也会在预算用尽时停
        let verdict = evaluate(false, "in_progress", round, max_rounds, dispatched_total, max_total, budget, budget);
        assert_eq!(verdict, LoopVerdict::BudgetExhausted);
        // 轮次闸门
        let verdict = evaluate(false, "in_progress", max_rounds, max_rounds, dispatched_total, max_total, 0, budget);
        assert_eq!(verdict, LoopVerdict::MaxRounds);
    }
}
