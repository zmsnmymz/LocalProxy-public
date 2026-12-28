# LocalProxy 1.0 · 一次调用管理主代理、PAC 和转发

> **1.0.1 更新**　以下为默认行为。可信宿主可显式选择[启动中断核验与手动恢复](Recovery101.md)，只对启动和单项修复生效。

需要 Windows 和 PowerShell 7.4+。宿主先在普通权限下核验三路监听归属、可执行文件、同一用户与登录会话、进程创建身份和各自的本地业务回执。模块没有通用进程查杀、下载、系统设置、计划任务或后台监视能力。个人桌面和此模块互相独立。只导入模块不会启动服务。

## 最短接法

~~~powershell
Import-Module "$package/scripts/LocalProxyHost.psm1"
# 只核对，无目录、无写入
$view = Invoke-LocalProxyHost -Action Inspect -Capture $read
# 全部既有入口改走同一份受控意图，旧守护与锁确证退出后再启用以下路径
$hostArgs = @{
    Root=$stateDir
    WitnessDirectory=$witnessDir
    Capture=$read
    StartMain=$startPair
    StartPool=$startForward
    RepairMain=$startOnlyMissing
    StopMain=$stopPair
    StopPool=$stopForward
}
# 首次由管理方显式执行一次，双目录全新且互不嵌套
$baseline = Invoke-LocalProxyHost @hostArgs -Action Initialize
# 每次既有触发只调一行，登录共享入口用 Shared，监督入口用 Supervisor
$result = Invoke-LocalProxyHost @hostArgs -Action Trigger -Origin Shared
~~~

上面的变量是宿主已核准的目录和同步回调。只有主代理、PAC、转发全在且已核对时无需启动委托即可接纳。禁止在返回后另行补发。按需给委托即可，缺少动作权限不代办。初始化返回 inventory_only，仅建立基线。先用 Inspect 平行核对，统一写入者后才启用 Trigger。不要与直接调用底层模块的旧入口混用同一意图。升级前若有旧暂停、写入不明或在途记录，先保持抑制并由原管理方核清，不准另建目录绕过。

## 每次 Capture 都要重新取证

无参，只返回一个含六项的哈希表。大小写、键数、布尔类型严格。以下仅展示键与来源，不可将示例当成现场证据。

~~~powershell
@{
    Context=$context
    Main=@{Guard=$oldMain; Lock=$mainLock}
    Pool=@{Guard=$oldPool; Lock=$poolLock}
    Proxy=@{Service=$proxyOwner; Id=$proxyTag; Reply=$proxyReply}
    Pac=@{Service=$pacOwner; Id=$pacTag; Reply=$pacReply}
    Forward=@{Service=$forwardOwner; Id=$forwardTag; Reply=$forwardReply}
}
~~~

- Context 是[底层契约](LocalLifecycle.md)前四行的 15 项。AsOfMs 取整帧最早的 Environment.TickCount64，到每次判定时须非未来且严格小于 5000 毫秒。Identity 和 LoginId 分别绑定受信安装主体、本次真实登录。Trusted、PathsOk、SingleWriter、AllGated、NewLogin、MainAllowed、PoolAllowed 均为布尔。High 只取 Limited、Disabled、Absent，Startup 取 Shared、Absent，Login 和 Supervisor 各取 Limited、Disabled，Flight 取 Idle、Pending。登录共享文件及可能委托登录的老入口都受同一门约束才可报 AllGated。新登录需要独立证据。
- Guard 取 Absent、Owned、Unknown，Lock 取 Free、Owned、Unknown。旧守护仍在或锁不明时 Inspect 保留三路读数，Reason 为 legacy_owner，动作路径阻断。旧守护确证退出并交出写权后，单独按业务实例接纳。底层 Held 表示已核定业务占用，不能据此推断旧守护仍在。
- Service 为 Owned 时，Id 必须是对应服务的非敏感稳定实例标识，换进程即变，禁止仅 PID、端口或名称。主与池不能指向同一实例。其余取 Absent、Present、Unknown，Id 为空串。服务确证不存在、没有在途且对应地址也空闲才给 Absent 和 Reply=None。占用者不明用 Present 或 Unknown。Reply 取 Ok、Failed、None、Unknown。只在有独立业务回执时给 Ok，明确失败用 Failed。仅 TCP 可连、只有 CONNECT 200、PID 存在、未完成核验均不给 Ok。
- 代理和转发各自核对自己可达的本机业务端。PAC 要求当前受信分发响应及预期正文。可在原 Python 宿主内用 [desktop_reply](pac_transport/README.md) 对照当轮批准模板与现有分流状态。不读远站、不采集真实凭据。宿主负责将已验证的每一路关联到它的进程与当前请求，并设置各调用时限。

## 一次动作的边界

各委托签名均为 `param($expectedId,$context)`，仅同步返回一个布尔真才进入结果复读。context 有 Identity、LoginId、Operation、Role、Phase、Serial、RequestId、Instances、Missing。主角色 Instances 仅有 Proxy 和 Pac，池仅有 Forward。Start 时 expectedId 为空，Stop 与 Repair 时为当前组合摘要。宿主按 Instances 再核真实进程句柄和创建身份，临执行再次确认意图、缺席与唯一权限。任何疑义停止，禁止按名称停服务。启动后须能同步复读业务。进入委托后抛错、缺回执、部分执行或状态不符时，Pending 保留，禁止重放。

| 观测 | 本轮行为 |
|---|---|
| 主代理与 PAC 同时 Ready，转发 Ready | 接纳三路，多次触发均零启动。 |
| 主两项都 Missing，池 Ready | 可调用 StartMain 一次。单缺池只允许 Supervisor 调 StartPool。 |
| 主一项 Ready，另一项 Missing | 只有显式传入 RepairMain 的 Trigger 可补缺，Operation 为 Repair，Missing 为 Proxy 或 Pac。保留项的实例在复读中必须不变。默认关闭，不能整组重启。若池也确证缺席，本次只补主组，后续由独立 Supervisor 核对。 |
| 双角色全缺 | 仅对已核实且未消费的真实新登录先主后池。已运行后双失联不冷启。 |
| 任一路 Broken 或 Unknown | 不补开。保留可核对的其他读数。过期、锁冲突、证据无效或有在途也不得启动。 |

返回 State、Reason、Phase、RequestId、Suppress、Actions 及 Main、Pool、Proxy、Pac、Forward、MainGuard、PoolGuard。动作计数以委托为单位。主两项只就绪其一时 Main 汇总为 Unknown，请看两项明细。阶段和最近一次读数分开，Blocked 或 Wait 下不得据读数授权。Status 仅核对记录。Running 且 verified 并且三路 Ready 才能说本次本地核对全部通过，restored_subset 仅确认原范围。均不保证公网出口、游戏接管或缓存撤销。

手动 Pause 使用 StopPool 再 StopMain，Resume 仅按原范围恢复。未覆盖全部入口会有 pause_conflict，零动作时用原 RequestId 显式 CancelPause，不自动启动。部分主组先核清，不按全缺暂停。单侧回放防护、动作前取证失败和验后漂移按[底层约束](LocalLifecycle.md)执行。宿主需保护回调、路径与双目录，无法防止二者一致回放或不可信调用者编造证据。

源码验收见 scripts/verify-100.ps1，需新目录和已有 Python 3.12。合成业务只在私有回环测试进程内，正式 Windows 包不携带这些进程或测试脚本。
