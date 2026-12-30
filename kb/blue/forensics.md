# 蓝队：取证与样本处理（blue）

## 样本只读提取（extract_payload）
把可疑文件只读拷贝进 vault 并计算哈希（SHA-256），不改动原文件、不执行样本。记录原始路径、大小、哈希、时间。

## 动态分析（memdebug / dynamic_analyze）
- 在 Sandboxie 盒内启动样本，扫描新出现进程的私有内存行为字符串（powershell、CreateRemoteThread、VirtualAllocEx、Run 键、URLDownloadToFile 等）。
- 校验样本 SHA-256；未安装 Sandboxie 时 fail-closed（不执行，返回 blocked）。
- 网络隔离由 bluebox 的 sandboxie 差分验证负责，结果里如实标注是否已验证。
- 超时后收尾终止本次窗口内仍在运行的沙箱进程。

## 交接人工（prepare_dynamic_analysis）
生成人工交接物（运行脚本、操作手册、handoff.json）；AI 不执行样本，动态分析由人工确认后进行。

## 取证采集（kape）
按 KAPE 目标/模块采集主机痕迹，默认只出计划；采集前确认目标目录与磁盘空间。采集后归档证据链与哈希。

## 时间线
把所有事件按时间排序：首次观察、处置动作、恢复动作、复盘结论。时间线里每条都要有来源（日志、任务 id、告警）。
