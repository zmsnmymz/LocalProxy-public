# 一次调用即可核对启动、暂停与恢复

Windows 上的宿主使用 PowerShell 7.4 或更高版本。宿主先确认调用者确实是批准的普通权限身份，再把两条原启动路径改为共同调用。旧路径不能在返回后无条件启动。模块只管意图和回调，不安装、不建任务、不提权、不轮询、不查账户、不改代理。

~~~powershell
Import-Module "$package/scripts/LocalLifecycle.psm1"
$p = @{
    Root = $intentDirectory
    WitnessDirectory = $independentDirectory
    ReadState = $freshSnapshot
    Apply = $oneOwnedOperation
    Verify = $verifyBusiness
}
# 既有登录共用入口到达时只调用一次，监督入口改为 Supervisor。
$result = Invoke-LocalLifecycle @p -Action Trigger -Origin Shared
~~~

**初次接入**　由可信管理方对两个全新、互不嵌套的受控本地目录显式执行一次 `Initialize`。只登记主体。若证据表明并非新登录或角色已经出现，同时记住该次登录，初始化不证明业务。已有状态不可重新初始化。手动 `Status` 只读。手动操作均用默认 Manual 来源。

**主动暂停**　调用 `Pause` 先保存意图，阻止合作入口启动，再先停池、后停主。H 仍有旁路或 U 未纳入同一门时，`Pausing / pause_conflict` 只代表已约束合作方，未停止业务，后续合作登录也会被拦。若请求从未执行动作，显式 `Invoke-LocalLifecycle @p -Action CancelPause -RequestId $result.RequestId` 可取消这一次请求，只解除意图，不启动任何程序。已停过或动作去向不明时禁止取消。不得盲删意图或旧见证。

**恢复**　`Resume` 只恢复这一轮实际停下的角色，先主后池。原来缺席的角色不补开。`restored_subset` 仅确认原范围。终验缺失保留 Pausing 或 Resuming，显式同向再试只补未执行的动作和核验。已有未确认动作、身份或状态漂移须人工核实，不重复执行。状态读取的 record_only、初始化的 inventory_only 和取消的 cancelled_only 都不能作为业务成功。返回 State、Reason、Phase、RequestId、Suppress、Actions，Actions 是本次尝试次数。Wait、Blocked、过渡阶段均不得另行补拉。

## 三个回调

ReadState 无参，返回恰好 21 个键的普通哈希表。字符串按大小写精确匹配。所有证据必须由宿主实证，不能将 PID、时间、任务名或未发现错误当作验证。

| 字段 | 类型与要求 |
|---|---|
| AsOfMs | Int32 或 Int64。整组证据最早采样时的 Environment.TickCount64，非负，读取时年龄至少 0 且小于 5000 ms。每次重新取证。 |
| Identity、LoginId | 字符串。前者稳定绑定可信安装与主体，后者为本次实际登录的唯一标记。用非敏感标签。 |
| Trusted、PathsOk、SingleWriter、AllGated | 严格布尔。分别确认当前普通令牌及登录归属、完整路径和状态目录、唯一发起者、全部现存入口都在真正执行前受同一意图与互斥约束。H 即使已经是普通权限仍可能请求登录入口，U 与登录共用文件仍能单独到达。无法排除旁路时 AllGated 必须为假。 |
| NewLogin、MainAllowed、PoolAllowed | 严格布尔。核实的新登录上下文及原允许的主、池角色。仅当两者都缺失且两锁空闲、所有权与所有入口已核对、没有在途、两项原允许、已证实的新登录尚未消费，才允许按顺序冷启动一次。双失联不自动视为冷启动。首次启动前若角色未获准或回调尚未就绪，不消耗新登录资格。重新取证仍属同一次新登录方可申请。已实际调用但回执丢失会阻断再次执行。 |
| High、Startup、Login、Supervisor、Flight | 字符串。H 取 Limited、Disabled、Absent，U 取 Shared、Absent，L 与 S 各取 Limited 或 Disabled，Flight 取 Idle 或 Pending，覆盖其他在途、排队与延迟动作。未知阻断，确有在途则等待。 |
| Main、Pool，MainLock、PoolLock，MainId、PoolId | 字符串。Ready 对应同一实例持续 Held 且 ID 非空，必须含独立业务回执。Missing 对应已证 Free 且 ID 为空。Broken、Unknown 或矛盾证据不允许拉起。 |

Apply 接受 `($op,$role,$expectedId,$context)`。只收 Start 或 Stop 与 Main 或 Pool。Stop 必须仍为该 ID 的已核实实例，Start 的 ID 为空且临执行前重新核实缺席。用 context 的 Identity、LoginId、Role、Operation、Phase、Serial、RequestId 绑定这一次同步动作。只能管理确有授权且持有归属证据的对象。不得按名称结束进程、重启任务、回写 H 或改登录目录。唯一成功回执为布尔真，随后还必须能独立读回。Verify 只接收 Running 或 Paused，核对本次目标范围及独立业务后返回单个布尔值，不能执行恢复。

L 或 S 已禁用时，U 与 H 不代替它们。模块不重开任务，不能经此入口启动、停止在跑角色或恢复原角色。角色本来未获许可且已缺席时，不补开它。状态记录与暂停前提均需核对。已保存意图但尚未动作时，仍可显式取消本次请求。

从原触发到完成回调均需有界。Shared 合并登录文件的不同来路，不据此归因。锁忙不自动重试。状态和见证路径不可重定向或复用 r2 旧目录，宿主负责防替换、硬链接和旧启动器绕行。摘要能发现单侧回放，不能证明双目录一致回放或不可信回调。保留至多 960 个登录摘要，达到边界时停止接受新登录，另行核对维护。桌面、任务令牌和系统真实接入须另验。
