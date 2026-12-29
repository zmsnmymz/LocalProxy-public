# LocalProxy

**Linux 1.2**　[安装、分流与恢复](linux/README.md) · [进程实测与 UU 游戏加速](linux/PROCESS.md) · Qt 6 桌面、命令行和只读 MCP。Windows 版本与启动方式保持不变。

**宿主补丁 1.0.1**　[启动中断后的恢复](scripts/Recovery101.md) · 桌面和 CLI 仍为 1.0.0。

**1.0.0 · Windows x64 · .NET 10 · 个人自用源码快照**

我想让桌面、命令行和 AI 助手管理同一个本机代理会话，同时给游戏和加速器留出原来的网络路径。这个仓库让不同的 AI 和人能对着同一版代码讨论问题。项目由 AI 协助开发和测试，代码里的工程名仍叫 `DshProxy`。

**第一次来看代码？** 从 [审阅指南](REVIEW.md) 开始。里面有入口文件、请求经过的模块和本版已知限制。

## 这个版本能做什么

- 通过 WPF、CLI 或本地 MCP 管理代理会话。Hysteria2 节点需要自行提供。
- 向明确配置过的应用提供带认证的本机 HTTP CONNECT 入口。目标限域名的 HTTPS 443。
- 普通流量和专用流量有各自的选路与失败处理。切换线路后，已有长连接可能继续使用旧线路。
- 没有配置此入口的游戏继续使用原生网络路径。没有全机透明接管，也不保证 UU 已接管游戏。已经进入代理的连接无法转交给 UU。

- 资料库暂时不可读时仍能断开。保存中断后可核验版本再恢复。已保存节点搭配固定端口可保留应用认证。
- 随包的 fetch 客户端在新连接建立前选择原生、通用、专用或拒绝。普通浏览器不会自动接入。
- 指定版本的 Windows curl 可以一次处理一份 HTTPS 清单。每项单独记录结果，即使整批退出码为零也能看出哪一项被拒绝。仅在隔离回环环境中验证。
- 主动接入的 .NET 应用可创建一次 HttpClient，随后访问的新域名按当前规则选路。仅在本机回环验证，未验证浏览器或公网。
- 支持独立设置 HTTP 代理的可信单进程应用可以选择 v2-auto，在每个新隧道建立时分流，默认关闭。国内规则由本机代理代连。只做过回环验证，未验证日常浏览器。退出桌面或换端口前先关闭客户端或清掉应用代理设置，客户端可能继续尝试旧端口。
- 新增默认关闭的 v2-secure。支持独立代理证书信任和公钥固定的客户端可以先核验本机代理，再发送认证信息。仅在隔离回环中验证。普通 HTTP 模式仍需在退出或换端口前清掉应用代理设置。窗口和侧栏现从构建信息读取版本。
- 桌面连接后可手动授权一个使用临时资料的独立 Edge 窗口，无需在浏览器里填写代理密码。只适配核对过的 Windows Edge 159.0.4402.55 构建。关闭入口会结束该窗口。此次仅完成隔离客户端和合成进程验收，尚未验证真实 Edge 浏览网页。
- 独立窗口支持 Edge 159.0.4402.55 和 159.0.4402.72，启动前核对同一版本的程序和配套库。修复了用小写文件名启动时桌面与管理工具无法互认的问题。退出旧版后，可在全新资料库内确认导入 0.19.0 当前保存的节点、分组、端口和规则。应用密码会更新，授权与连接不会继承。已在隔离环境复验，未用本版开启真实浏览器或迁移日常资料。
- 运行 DshProxy.Cli.exe pac-rehearsal 可在本机回环环境检查 Windows 自动选路、缓存和实际接收端。退出码 3 表示预演已完成，仍需保留现有代理。两轮都观察到临时直连到期后旧地址仍走直连，部分回环请求还绕过了指定代理。尚无适合系统接管的通用认证入口，不修改系统设置。
- 在隔离回环中，Windows 自带的 curl 8.13.0 接受一次私有配置，跟随六次跳转完成七次 HTTPS 请求。V2 调用 WinHTTP 核对代理选择。只更新 PAC 时，已启动的 curl 仍可能使用先前的直连例外。本机撤销并结束受管任务后，下一跳没有发出。系统接管仍关闭。
- 在隔离回环实验中，Node.js 和 .NET 进程共用一个 HTTPS 代理端口，各自获得授权，建立新隧道时使用当前规则。撤销其中一个进程的授权后，另一个仍能访问。两个客户端均单独配置了证书信任，仅支持 HTTPS CONNECT。普通 HTTP、默认信任和系统代理接管仍未通过。
- 用 pac-build 离线生成基础分流脚本，按域名补充桌面和手机各自的规则。六个受保护的域名后缀只返回代理。IPv6 的压缩和展开写法会先统一。命令只输出结果，保留现有系统设置。
- 现有 Python 服务可直接接入 PAC 分发组件。它只接收与宿主批准的摘要相符的静态正文，桌面可选用本地临时规则，手机只替换代理地址。桌面和其他连接分别限额，组件本身不监听端口，也不记录访问地址。
- 给现有服务加入可选的 UU 临时规则模块。宿主核实当前进程、连接和内核回执后，只有桌面脚本会加入短期例外。换节点时先撤下旧建议，手机沿用静态规则。已缓存的旧脚本和已建立的连接可能继续沿用旧路线。
- 为已有的启动和恢复脚本提供一个可选模块。多个入口同时触发时，只有一个能发出启动请求。回执不全时保留待确认记录，避免重复操作。模块本身不会安装服务、创建计划任务或更改代理设置。
- 启动或暂停前的最后一次检查失败时，确认动作没有开始且记录一致，下一次请求就可以重新核对。已经执行过的动作如果缺回执，仍然阻止重复执行。诊断会分别报告守护与服务的状态。
- 1.0 的宿主可以接纳已有的正常服务，也可以在另两项已核实时只补缺失的一项。旧守护在场时只做检查。安装包不会自行改写 Windows 启动项。个人版用独立资料库，默认离线。

[查看版本变化](CHANGELOG.md)

## 在 Windows 上编译与测试

安装 [Windows x64 .NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)，具体版本见 [global.json](global.json)。在仓库根目录用 PowerShell 执行下列命令。首次还原可能访问 NuGet。

```powershell
dotnet restore DshProxy.slnx --locked-mode
dotnet build DshProxy.slnx -c Release --no-restore
dotnet test tests/Specs/Specs.csproj -c Release --no-build --no-restore
```

本次发布从独立目录构建，使用本地依赖缓存。Release 构建 0 警告、0 错误，Specs 1203 项通过，无跳过。以上结果覆盖这份快照的自动化测试，未验证公网质量、长时间运行或真实游戏加速。

这里提供可编译的源码与测试。运行真实代理另需匹配的 Mihomo 内核与用户自己的配置。请保留内核身份校验。

## 离线查看 PAC

完成上面的构建后，可以在 PowerShell 7 中生成一份示例。命令只向终端输出数据，不启动代理，也不改 Windows 设置。示例端口 49191 不能说明本机已有服务在监听。

~~~powershell
$json = dotnet run --project src/Cli/Cli.csproj -c Release --no-build --no-restore -- pac-build --port 49191 --json
if ($LASTEXITCODE -ne 0) { throw '编译 PAC 失败' }
$result = $json | ConvertFrom-Json
$bytes = [Convert]::FromBase64String($result.data.pacBase64)
if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)) -cne $result.data.sha256) { throw '摘要不符' }
[Text.Encoding]::UTF8.GetString($bytes)
~~~

补充规则可通过 `--overlay-stdin` 传入，格式见 [StaticPacTests.cs](tests/Specs/StaticPacTests.cs)。公开快照使用脱敏样例，生成结果与个人配置会有差异。生成的脚本和 Base64 都能读出你写入的域名，请留在本地。

## 本地验证 PAC 分发

在仓库根目录完成 Release 编译后，用 PowerShell 7 和 Python 3.12 运行下面的命令。测试只用本机回环地址和示例规则，完成后关闭自己的监听端口。

~~~powershell
$cli = (Resolve-Path 'src/Cli/bin/Release/net10.0').Path
New-Item -ItemType Directory -Force "$cli/scripts" | Out-Null
Copy-Item -LiteralPath 'scripts/pac_transport' -Destination "$cli/scripts" -Recurse -Force
python -I -B -S scripts/verify-25.py --package "$cli"
python -I -B -S scripts/verify-26.py --package "$cli"
~~~

第一条测试核对分发，第二条核对临时规则、过期和 Windows 缓存。两条命令都应以 `PASS` 收尾。需要嵌入现有服务时，请先读[接入说明](scripts/pac_transport/README.md)。由宿主单独指定允许加载的静态规则摘要，示例测试值只适用于这个仓库的测试数据。

### 关于游戏加速器

即使电脑上没安装 UU，也可以跑这些测试。示例只使用合成输入和回环地址。程序库不会搜索已安装的游戏或接管网络，也不会替你启动加速器。已打开 UU、某个地址得到直连建议、游戏实际被加速，是三件需要分别核实的事。

### 验证多个启动入口同时触发时的行为

用 PowerShell 7.4 或更高版本，在仓库根目录运行以下命令。测试创建临时回环服务，模拟登录、暂停、恢复和状态冲突。它不会触发系统计划任务。结果保存在新建的临时目录中。

~~~powershell
$checks = Join-Path $env:TEMP ("localproxy-" + [guid]::NewGuid().ToString('N'))
pwsh -NoProfile -NonInteractive -File .\scripts\verify-27.ps1 -Module "$PWD\scripts\LocalLifecycle.psm1" -NewDirectory $checks
Get-Content "$checks\summary.json"
~~~

通过回环测试后，仍需由宿主逐项确认真实进程、锁和服务响应。接入前请看[启动与恢复说明](scripts/LocalLifecycle.md)。

另有一组测试专门模拟读写中断。它能检查最后一次核对失败时是否保留了已经执行的步骤，以及下次是否会重复操作。

~~~powershell
$stateChecks = Join-Path $env:TEMP ("localproxy-state-" + [guid]::NewGuid().ToString('N'))
pwsh -NoProfile -NonInteractive -File .\scripts\verify-28.ps1 -Module "$PWD\scripts\LocalLifecycle.psm1" -NewDirectory $stateChecks
~~~

诊断返回 `LocalReady` 只代表本机服务有回执。要判断网站能否打开，还得看应用的实际请求。

## 快照和维护范围

- 仅包含 1.0.0 解决方案、测试、必要的示例数据和公开说明。两组分流样例中的 12 个域名已替换为示例域名，见 [审阅指南](REVIEW.md#快照范围)。
- 不含真实节点配置、运行日志、私有提交历史、内部审查报告或安装包。本仓库保留已验收版本的公开快照。
- 个人实验项目，不提供技术支持、更新承诺或生产可用性保证。暂不接收外部贡献。
- 项目自有代码暂未授予开源许可。第三方组件沿用各自许可，见 [第三方声明](THIRD_PARTY.md)。
