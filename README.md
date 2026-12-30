# oakridge — 三端编排层（Rust 桌面应用）

oakridge 是 **只做编排** 的桌面应用（Rust + egui/eframe，单 exe，无 WebView）：
输入情报与目标 → 用 OpenAI 兼容 LLM 做分析 → 编排任务 → **人工确认后签发 scope 授权** →
把任务下发给三个执行 agent：

| Agent | 项目 | 角色 | 接口 | 方向 |
|---|---|---|---|---|
| PTS-Console 红队 | pts-console（`<pts-console 目录>`） | 授权范围内渗透测试 | oakridge 提供 `http://127.0.0.1:8721/oakridge/v1/*`，pts-console 拉取已签名 scope + 授权任务并回报结果 | pts-console → oakridge |
| Bluebox 蓝队 | bluebox（`<bluebox 目录>`） | 应急响应 | `POST http://127.0.0.1:8730/api/agent/v1/tasks`（taskhub；非本机白名单主机必须 AES-256-GCM + HMAC 信封，全程审计） | oakridge → bluebox |
| MemDebug 动态分析 | MemDebug（`<memdebug 目录>`） | bluebox 捕获 payload → Sandboxie 沙箱 → 动态分析 | `POST http://127.0.0.1:8740/api/agent/v1/dynamic/analyze`（仅 127.0.0.1，X-Agent-Token） | oakridge → memdebug |

oakridge 自身**不执行任何针对目标的实际操作** —— 它只做分析、编排、授权签发（人工确认）与下发。

## 运行

```powershell
cd <oakridge 目录>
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
   `permitted_actions` 内会被拦下记 blocked）。页面上方是 **自动编排循环** 控制区（见下）。
4. **Key 与 Scope 签发**（原「Scope 授权」页）：
   - **① 签名密钥**：密钥文件路径（默认 `keys/operator.key`，相对 oakridge 目录）与 `key_id`；显示存在状态 /
     字节数 / 指纹（sha256 前 16 位，不回显密钥）；「生成 256 位新密钥」生成 64 个 hex 字符（与 pts-console
     `pts-scope-sign --generate-key` 同格式、可互换）；已存在时需勾选「覆盖已有密钥」。
   - **② Scope 模板**：显示与 `pts-scope-sign --template` 同结构的完整模板 JSON（targets / excluded /
     permitted_actions / requires_approval / limits / autonomy 示例值，可编辑）；「用内置模板重置」；
     「应用模板 JSON 到表单」把模板解析成表单字段。
   - **③ Scope 字段**：按书面授权填写全部字段（含 cloud_accounts / mobile_base_stations /
     autonomy）→ 「提交人工确认签发…」→ 确认窗口（摘要 + 勾选“已人工核对授权书与以上范围，确认签发” +
     操作员）→ 用所选密钥做 HMAC-SHA256 签名（与 pts-console `pts-scope-sign.exe` 同一口径，已交叉验证）→
     写 `data/scopes/`、页面显示最近签发 JSON 预览，并通过本地接口交给 pts-console。
5. **Agents 状态**：三端端点、健康检查、红队任务数 / 最近拉取时间 / 当前已签发 scope。
6. **审计**：哈希链审计记录 + 「校验审计链」。

## 自动编排循环（v1.0）

oakridge 是一整套自动任务框架，而不是单次下发：

```
        ┌────────────────────────────────────────────────────────────┐
        │  oakridge：目标 + 授权动作 + 已执行任务结果摘要              │
        │     ↓ 下发（第 1 轮用现成待办/上次分析建议，不调 LLM；       │
        │           后续每轮由 LLM 根据结果摘要给出下一批任务）        │
        │  PTS-Console（红队，拉取 scope+任务，POST 回结果）            │
        │  Bluebox（蓝队 taskhub，同步返回结果）                       │
        │  MemDebug（动态分析，轮询到终态）                            │
        │     ↓ 回传报告 / 输出结果                                   │
        │  oakridge 合并结果 → 截断摘要 → 调 LLM：进展? 达成? 下一轮?   │
        └───────────────┬───────────────────────────────▲────────────┘
                        │ 未达成：去重后下发下一轮          │
                        └───────────────────────────────┘
```

操作：在「任务编排」页填写 **目标** → 点 **开始自动编排**；可随时 **停止循环**。
控制区显示 轮次 / 已下发任务数 / token 已用÷预算 / 实时状态与循环日志。

### 循环何时结束（硬闸门，防跑飞 + 防烧 token）

| 结束条件 | 说明 |
|---|---|
| **目标已达成** | LLM 返回 `goal_achieved=true` 或 `status=achieved` |
| **模型判断 blocked** | LLM 返回 `status=blocked`（当前条件无法继续推进） |
| **模型未给出新任务** | `next_tasks` 为空或全部被去重过滤 |
| **本轮没有任何任务成功** | 全部 blocked/failed/超时 → 停下来等人工检查，不盲目再调 LLM |
| **最大轮次**（默认 5） | `loop.max_rounds` |
| **每轮最多任务**（默认 4） | `loop.max_tasks_per_round`，超出的下一轮不累计 |
| **总任务上限**（默认 20） | `loop.max_tasks_total` |
| **token 预算**（默认 30000） | `loop.token_budget`；累计 `usage.total_tokens`（缺失时按字符估算）到顶即停 |
| **等待回传超时**（默认 300s） | `loop.wait_timeout_s`；超时任务记 failed 并继续判断 |
| **操作员手动停止** | 「停止循环」/ 关闭应用 |

循环只允许已签发 scope（`Key 与 Scope 签发` 页人工确认后签发）生效；红队动作不在 `permitted_actions`
内的任务会被拦下记 `blocked`；下发仍走三个 agent 的既有接口，oakridge 自己不执行任何目标操作。
所有循环事件（`loop_started` / `loop_stopped` 及原因、轮次、token）写入哈希链审计。
循环参数保存在 `data/config.json` 的 `loop` 段。

### 循环里怎么省 token

- **首轮不调 LLM**：优先用计划里已有待办，其次用「情报与目标」已缓存的分析建议；都没有才做一次初始规划（round 0，附带截断的 intel）。
- **每轮只发一份压缩摘要**：系统提示（约 250 token）+「目标 / 轮次 / 剩余预算 / 授权动作 / 最近任务结果」；每个结果按 `max_result_chars`（默认 500）截断，摘要总长上限 3500 字符，超出从最新往前保留、旧的省略并标注条数。intel 只在 round 0 附带，不重复发送。
- **无对话历史**：每轮 `system + user` 单轮请求，不累积上下文。
- **任务去重**：同 `(agent, action, 规范化 targets)` 的任务只下发一次（`loopctl::eligible_next_tasks`），模型重复推荐不会重复执行/重复烧 token。
- **真实用量记账**：读响应里的 `usage.total_tokens`（Ollama / llama.cpp / OpenAI 兼容端点均提供），累计到 token 预算硬上限。
- **没必要就不调 LLM**：本轮全失败 → 直接停；模型给不出新任务 → 直接停。

---

## 提示词与 RAG 向量知识库（面向红队/蓝队，防幻觉）

模型输出只当作「建议」：一批**面向红蓝队、带防幻觉硬规则**的提示词 + 本地 **RAG 向量知识库** +
确定性的**防幻觉校验**（guard）三件事配合，把「模型编造」挡在计划与下发之外。

### 1. RAG 向量知识库（`src/rag.rs` + `kb/`）

- **语料**：`kb/` 下三组 markdown（编译进二进制，也可由用户在 `data/kb/**/*.md` 或配置的
  `rag.kb_dir` 增改/覆盖）：
  - `kb/red/` 红队方法论：授权侦察与扫描、Web/认证测试、验证与证据规则（L0–L4）、报告纪律；
  - `kb/blue/` 蓝队方法论：分级初判、隔离与封禁（TTL/回滚/保护名单）、取证与样本、检测与遥测、恢复与复盘；
  - `kb/shared/` 共享：授权与 scope 边界、防幻觉规则、证据与置信度、执行 agent 能力与合法 action 清单。
- **切块**：按 markdown `## ` 小节切块，单块 ≤ 420 字符；每块带 domain（red/blue/shared）与标题。
- **向量（不花 token）**：本地哈希嵌入 —— ASCII 词项（小写）+ CJK 单字与二元组，FNV-1a 散列到
  384 维带符号累加，L2 归一化；余弦相似度检索。不调用 embedding API，不把情报发给第三方，离线可用。
- **索引缓存**：`data/kb_index.json`（块 + 向量 + 语料 hash）；hash 一致直接复用，语料变化自动重建。
- **有界检索**：`rag.top_k`（默认 3）、`rag.max_snippet_chars`（默认 240）、`rag.min_score`（默认 0.05）。
  命中片段以 `[K1]..[Kn]` 注入提示词；模型引用 K 编号后由 guard 核对是否真实存在。
- **UI**：设置 → 「RAG 向量知识库」可开关、调参、查看语料统计（红/蓝/共享块数）、「重建知识索引」。

```jsonc
// data/config.json 的 rag 段
"rag": { "enabled": true, "top_k": 3, "max_snippet_chars": 240, "min_score": 0.05, "kb_dir": "" }
```

### 2. 提示词（`src/plan.rs`）

- `SYSTEM_PROMPT`（初始情报分析）与 `LOOP_SYSTEM_PROMPT`（每轮循环分析）重写为**红蓝双视角 + 防幻觉硬规则**：
  1) 只依据输入情报/结果摘要与 `[K#]` 知识，**不得编造 IP/域名/端口/版本/CVE/命令输出**；
  2) 资产 value 必须逐字来自输入；3) 假设必须标注 confidence 与 basis；4) 每个任务必须写
     `rationale`（机制依据）、`expected`（可证伪的预期观察）、`basis`（引用任务 id 或 K#）；
  5) 禁止 scope 外目标与 DoS/外传/持久化/社工；6) 预算有限，只给能推进目标的最小任务集。
- 输出 schema 增加引用字段：`evidence_refs`（循环决策）与 `recommended_tasks[].basis`。
- 知识片段由 `format_knowledge()` 渲染成 `knowledge (只能引用下列编号，不得编造编号): [K1] …`。
- **JSON 修复重试**：输出不是合法 JSON 时，用 `LOOP_REPAIR_PROMPT` / `ANALYZE_REPAIR_PROMPT`
  做**一次**格式改写重试（不许多加事实/编号），避免因格式问题直接停掉循环白烧已用 token。
- token 仍然有界：系统提示约 250–350 token；知识片段受 top_k/字数上限约束；无对话历史。

### 3. 防幻觉校验（`src/guard.rs`，确定性、无网络）

LLM 的建议进入计划前必须过这几道硬校验（不通过就剔除并记入循环日志与审计 `grounding_guard`）：

| 校验 | 规则 | 失败处理 |
|---|---|---|
| 引用 | `evidence_refs` / `basis` 只能引用真实存在的任务 id 或 `K1..Kn`（接受 `[K1]`、`k1` 写法归一化） | 不存在的引用剔除；任务若给了 basis 但全是伪造引用 → 整条丢弃 |
| 目标 | red 任务 targets 必须在 scope targets 内且不在 excluded（IPv4 CIDR 包含与子集 / 域名精确与单层 `*.` 通配 / URL 边界匹配，防 `app.example.com.evil.com` 伪后缀） | 越界目标剔除；剩余为空 → 丢弃该任务 |
| 动作 | red 任务的 action 必须在 scope `permitted_actions` 内 | 丢弃并记录原因；未授权任何动作时所有 red 任务被剔除 |
| 归一化 | memdebug 的 action 归一为 `dynamic_analyze`；agent 名归一为 red/blue/memdebug | — |
| 提示 | blue 动作不在已知类型内只记 note（仍下发，由 bluebox 裁决） | — |

循环层还有任务去重（`loopctl::eligible_next_tasks`）与轮次/任务数/token 预算硬上限（见上一节）。

---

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
$env:PTS_SCOPE_SIGN_EXE='<pts-console 目录>\pts-scope-sign.exe'; $env:PTS_SCOPE_KEY='<pts-console 目录>\keys\operator.key'
cargo test scope::tests::cross_check_with_pts_scope_sign
```

覆盖（32 项）：scope 签名/验签往返 + 篡改检出 + pts-scope-sign.exe 交叉验签；信封密封/解开/篡改；
截断保留首尾；`dump_envelope_for_interop` / `open_envelope_from_python` 与 bluebox 跨语言互操作；
自动编排循环：停止判定优先级（达成>受阻>预算>轮次>任务数）、任务去重与每轮上限、循环提示词有界且只含最新任务、
LLM 响应 usage 解析与估算回退、多轮「下发→回传→再分析→达成」模拟；
RAG：CJK/ASCII 分词、嵌入确定性与归一化、切块长度与唯一 id、默认语料覆盖红/蓝/共享、
红队与蓝队查询各自命中、索引缓存命中与语料变化后失效重建；
防幻觉 guard：scope 目标匹配（CIDR/通配/URL 边界/excluded）、伪造引用剔除与整任务丢弃、
越界目标与未授权动作剔除、memdebug 归一化、achieved 状态归一化、`[K1]`/`k1` 引用归一化；
提示词：防幻觉规则/红蓝说明/引用要求存在、知识片段渲染与有无知识两种情况、老格式 JSON 兼容解析。
