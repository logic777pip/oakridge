# 共享：执行 agent 能力与合法 action（shared）

## PTS-Console 红队（agent=red）
授权范围评估工作台。action 取值必须来自 scope 的 permitted_actions：
osint_lookup（公开数据）、passive_recon（被动情报）、audit_static/audit_dependency/audit_config/audit_cloud_posture（只读审计）、active_scan（存活/端口）、service_fingerprint（服务指纹）、content_discovery（内容发现）、auth_testing（认证测试）、credential_use（凭据使用，需批准）、exploit_verification（利用验证，需批准）。
由 pts-console 主动拉取任务，完成后回传报告。

## Bluebox 蓝队（agent=blue）
蓝队应急与主机防御。action 取值：
只读：status（状态摘要）、search（日志/报告检索）、read_report（读报告）、extract_payload（样本只读提取进 vault+哈希）、prepare_dynamic_analysis（生成人工动态分析交接物）。
写（改变主机状态，非本机默认拒绝）：contain_block（封禁 IP/域名，带 TTL）、contain_unblock（解除）、whitelist_add/whitelist_remove（白名单）、kape（KAPE 取证采集，默认只出计划）。

## MemDebug 动态分析（agent=memdebug）
action 固定 dynamic_analyze；params 需 payload_path，可带 sha256、timeout_s、box、wait。仅本机回环接口。

## 任务字段约定
每个任务：agent、title、objective、action、targets（red 必须是授权目标）、params（对象）、rationale（机制依据）、expected（可证伪的预期观察）、basis（依据引用：任务 id 或 K#）。

## 什么时候用哪个 agent
- 需要向授权目标发包 → red（如 active_scan/service_fingerprint/content_discovery）。
- 需要检测、检索、处置蓝队主机 → blue（如 status/search/contain_block）。
- 需要动态分析一个已捕获的 payload → memdebug（dynamic_analyze），可先由 blue 的 extract_payload 取得 payload_path。
