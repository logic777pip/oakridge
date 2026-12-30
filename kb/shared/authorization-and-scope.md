# 共享：授权与 scope 边界（shared）

## scope 是唯一授权凭据
只有人工确认后签发的 scope 才能解锁动作。没有有效 scope 时应用处于只读模式：只允许 OSINT 等公开数据查询，不得向目标发包。

## 目标匹配
- CIDR：标准包含判断；excluded 优先于 targets。
- 域名：精确匹配 + 通配符 `*.example.com` 仅匹配一级子域，不匹配多级或裸域。
- URL：主机须命中 domains 或 cidrs 之一。
- 目标必须落在 targets 且不在 excluded。

## 动作类别
- 只读：osint_lookup、passive_recon、audit_static、audit_dependency、audit_config、audit_cloud_posture。
- 主动：active_scan、service_fingerprint、content_discovery、auth_testing。
- 敏感（需人工确认）：exploit_verification、credential_use、write_action、cloud_mutation。
- 硬性禁止（scope 无法放开）：denial_of_service、data_exfiltration、persistence、social_engineering、physical、supply_chain。

## 时间窗与急停
not_before 之前、not_after 之后不可执行非只读动作。急停触发后终止全部任务并锁定，解锁需重新验签并输入操作员凭据。

## 人工确认不可缓存
敏感动作的确认绑定到动作指纹（目标+工具+参数+时间戳），不可批量确认、不可复用。agent 只能提议，不能绕过内核。
