# oakridge — 三端编排层（Rust 桌面应用）

oakridge 是 **只做编排** 的桌面应用（Rust + egui/eframe，单 exe，无 WebView）：
输入情报与目标 → 用 OpenAI 兼容 LLM 做分析 → 编排任务 → **人工确认后签发 scope 授权** →
把任务下发给三个执行 agent：

| Agent | 项目 | 角色 | 接口 | 方向 |
|---|---|---|---|---|
| PTS-Console 红队 | `D:\PTS-Console`（pts-console） | 授权范围内渗透测试 | oakridge 提供 `http://127.0.0.1:8721/oakridge/v1/*`，pts-console 拉取已签名 scope + 授权任务并回报结果 | pts-console → oakridge |
| Bluebox 蓝队 | `D:\tran_mod\blue-team-agent`（bluebox） | 应急响应 | `POST http://127.0.0.1:8730/api/agent/v1/tasks`（taskhub；非本机白名单主机必须 AES-256-GCM + HMAC 信封，全程审计） | oakridge → bluebox |
| MemDebug 动态分析 | `D:\CEtest`（MemDebug） | bluebox 捕获 payload → Sandboxie 沙箱 → 动态分析 | `POST http://127.0.0.1:8740/api/agent/v1/dynamic/analyze`（仅 127.0.0.1，X-Agent-Token） | oakridge → memdebug |

oakridge 自身**不执行任何针对目标的实际操作** —— 它只做分析、编排、授权签发（人工确认）与下发。

## 运行

```powershell
cd D:\oakridge
cargo build --release
.\target\release\oakridge.exe
```

首次启动在 exe 同目录生成 `data/`（也可用 `OAKRIDGE_HOME` 指定）：

```
data/
  config.json              # 模型 / 三端端点 / 路径 / 本地接口
  oakridge_endpoint.json   # pts-console 用的本地接口地址 + token（粘贴到 pts-console config/oakridge.json）
  scopes/<engagement>.scope.json   # 人工确认后签发的 scope（HMAC-SHA256）
  plans/<engagement>.json  # 任务计划
  audit.jsonl              # 哈希链审计（prev_hash + hash）
```

## 界面（6 个页签）

1. **模型与设置**：OpenAI 兼容 base_url / api_key / model / temperature / max_tokens / 截断上限；
   预设 llama.cpp（`:8080/v1`）、Ollama（`:11434/v1`）、OpenAI；「刷新模型列表」调 `GET {base}/models`；
   三端端点（base_url / token / 强制加密）；scope 签名密钥路径；本地接口 bind/port/token。
2. **情报与目标**：粘贴情报与目标 → 「分析（调用 LLM）」→ 评估 / 资产 / 假设 / 约束 / 建议任务 → 加入计划。
3. **任务编排**：任务列表（agent / action / title / objective / targets / params JSON / rationale / status / result）；
   新增红/蓝/动态分析任务、保存/加载计划；「下发全部待办」—— 需已签发 scope（红队动作不在
   `permitted_actions` 内会被拦下记 blocked）。
4. **Scope 授权**：起草 scope 全部字段 → 「提交人工确认签发…」→ 确认窗口（显示摘要 + 勾选“已人工核对
   授权书与以上范围，确认签发” + 操作员）→ 用 `keys/operator.key` 做 HMAC-SHA256 签名（与 pts-console
   `pts-scope-sign.exe` 同一口径，已交叉验证）→ 写 `data/scopes/` 并通过本地接口交给 pts-console。
5. **Agents 状态**：三端端点、健康检查、红队任务数 / 最近拉取时间 / 当前已签发 scope。
6. **审计**：哈希链审计记录 + 「校验审计链」。

## 令牌消耗控制（LLM API）

- **只对显式操作调用**：只有点「分析（调用 LLM）」才发一次请求；没有后台轮询、没有自动重试。
- **无状态单轮**：每次只发 `system + user`，不累积对话历史。
- **输入截断**：情报超过 `max_intel_chars`（默认 4000）只保留首尾；召回结果按 `max_result_chars` 截断。
- **结果复用**：情报与目标未变化（hash 相同）时点分析直接复用上次结果，不消耗 token。
- **单次回复上限**：`max_tokens` 默认 1024；`max_tokens` 覆盖「评估 + 建议任务」的紧凑 JSON。
- **预估提示**：分析按钮旁显示 `预估输入 ≈ N tokens，回复上限 M tokens`（粗略估算）。
- **模型列表不轮询**：`GET /models` 只在点「刷新模型列表」时请求一次。
- 系统提示词约 300 token，约束模型只输出一个 JSON 对象（无解释、无 markdown）。

## 协议速览

### oakridge → pts-console（pts-console 拉取，仅回环）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/oakridge/v1/health` | `{"ok":true,"service":"oakridge"}`（无鉴权） |
| GET | `/oakridge/v1/scope` | `{"ok":true,"scope":{已签名 scope}}`；未签发 404 `no_signed_scope` |
| GET | `/oakridge/v1/tasks?agent=red` | 待执行的红队任务（status=queued/dispatched/running） |
| POST | `/oakridge/v1/tasks/<id>/result` | pts-console 回报 `{status, summary}` |

除 `/health` 外都要 `X-Oakridge-Token`；本地服务只允许绑定回环地址（`127.0.0.1` / `::1`）。

### oakridge → bluebox（taskhub，`/api/agent/v1`）

- `POST /tasks` body：`{task_id, kind, params, title, objective, targets, scope_ref, issued_by, created_at}`
- 本机：`X-Agent-Token`；白名单主机（非回环）：`X-Agent-Envelope: 1` + 信封
  `{v,kid,ts,nonce,alg,ct,tag,mac}`（AES-256-GCM + HMAC-SHA256；`enc=HMAC(master,"bluebox-task-enc")`,
  `mac_key=HMAC(master,"bluebox-task-mac")`；`master = hexdecode(token)`，不足 32 字节则 `sha256(token)`）。
- kind：`status` / `search` / `read_report` / `extract_payload` / `prepare_dynamic_analysis`（只读）；
  `contain_block` / `contain_unblock` / `whitelist_add` / `whitelist_remove` / `kape`（写，非本机默认拒绝）。
- 响应：`{ok, task_id, status: done|blocked|failed, result}`；`GET /tasks/<id>` 轮询。
- 详见 bluebox `docs/TASK_API.md`。

### oakridge → memdebug（仅 127.0.0.1，`/api/agent/v1`）

- `POST /dynamic/analyze` body：`{task_id, kind:"dynamic_analyze", params:{payload_path, sha256?, timeout_s?, box?, wait?}, scope_ref}`
- 响应 202 `{ok:true, task_id, status:"running"}`；`GET /tasks/<id>` 轮询到 `done|timeout|blocked|failed`。
- memdebug 在 Sandboxie box 内运行 payload 并扫描新进程内存指标；找不到 Sandboxie 时 fail-closed
  （`blocked`，不在沙箱外执行）。详见 MemDebug `README.md`。

## 测试

```powershell
cargo test
# 交叉验证（可选）：与 PTS-Console 的 pts-scope-sign.exe 同口径验签
$env:PTS_SCOPE_SIGN_EXE='D:\PTS-Console\pts-scope-sign.exe'; $env:PTS_SCOPE_KEY='D:\PTS-Console\keys\operator.key'
cargo test scope::tests::cross_check_with_pts_scope_sign
```

覆盖：scope 签名/验签往返 + 篡改检出 + pts-scope-sign.exe 交叉验签；信封密封/解开/篡改；
截断保留首尾；`dump_envelope_for_interop` / `open_envelope_from_python` 与 bluebox 跨语言互操作。
