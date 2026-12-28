# 1.0.1 · 启动中断后的恢复

本次更新 Windows 登录宿主。个人桌面、CLI 和数据格式版本仍为 1.0.0。仓库不含具体电脑的入口、任务定义、信任清单或运行状态。下载源码不会更改已安装的启动链。

## 使用

已接入此补丁的主机可以运行安装目录下的「一键恢复网络.cmd」。正常使用时无需点击。断网时只需运行一次，先等待本次核验。看到 Running、verified 和三个 Ready，说明本机服务通过检查。外部线路需单独判断。

如果回执仍显示阻断，保留状态、见证和启动日志。不要清空 Pending、删登录记录或重算见证。暂停中、归属不明、回执相互矛盾、已有动作仍在进行时都不能补开。

## 宿主接入

保持现有的普通权限、独占入口锁、脚本摘要校验和服务身份核对。将同版本的 LocalLifecycle.psm1 与 LocalProxyHost.psm1 作为一组固定。StartSlots.ps1 供已实现进程识别、文件校验及常规启动委托的安装宿主加载。它依赖宿主提供的上下文，不能单独运行。Rescue.ps1 只是同目录已安装 Entry.ps1 的调用前端。

常规 Trigger 显式传入 `-ReconcileStart`，Origin 仍按真实入口区分 Shared 或 Supervisor。仅用户明确发起 Rescue 时使用 `-Origin Supervisor -ReconcileStart -RecoverMissing`。禁止把 RecoverMissing 写入登录、定时或备用任务。Inspect、暂停、停止及原有的默认调用语义保持不变。

1. 预留启动或修复时把本次登录标识摘要随 Pending 一起保存。已执行但缺少回执时保留记录。
2. 后续触发在同一写锁下复查意图与见证、登录、服务身份、业务回执和许可。已确认目标就绪时可接纳现有实例。单凭超时或端口开放不能确认。
3. 缺项仍在时，同次登录不会自动重放待确认的启动。带来源记录的旧动作，在确证另一次尚未消费的新登录时可按当前缺项重新规划。旧版缺来源的未完成记录若仍未就绪，需要明确救援。
4. 手动恢复允许超过普通冷启动窗口后按新证据补缺。保留原登录历史。Supervisor 可在修好主组缺项并核实存活实例后，再补缺少的转发服务。新动作仍逐项预留和复验。
5. 入口只有进入 Trigger 且收到 Running、verified 和三路 Ready 才向用户报告恢复成功。Inspect 只表示观察结果。启动诊断中的 startRole 和 startCheck 记录确认进展，不含节点或认证信息。

## 离线复验

从仓库根目录在 Windows PowerShell 7.4 以上运行。两项测试使用临时空目录和合成回调，无需安装宿主。

```powershell
$dir = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
pwsh -NoProfile -File ./scripts/verify-recovery.ps1 -Module (Resolve-Path ./scripts/LocalLifecycle.psm1).Path -NewDirectory "$dir-base"
pwsh -NoProfile -File ./scripts/verify-host-recovery.ps1 -NewDirectory "$dir-host"
```
