# LocalProxy 1.0.0 审阅指南

先记录所读版本的提交号。需要复核同一个问题时，使用该提交的固定链接。

## 从哪儿读起

| 想弄清的问题 | 建议阅读顺序 |
| --- | --- |
| 桌面上的连接按钮做了什么 | [PersonalPage](src/Desktop/PersonalPage.cs) → [Operations](src/Desktop/Proxy/Operations.cs) → [Connection](src/Desktop/Proxy/Connection.cs) |
| CLI 和 MCP 如何访问桌面会话 | [Manage](src/Cli/Manage.cs) · [McpCodec](src/Cli/McpCodec.cs) · [LocalBus](src/Runtime/LocalBus.cs) · [Coordinator](src/Desktop/Proxy/Coordinator.cs) |
| 应用发起连接后如何决定去向 | [EntryGate](src/Desktop/Proxy/EntryGate.cs) → [ExplicitRequest](src/Core/ExplicitRequest.cs) · [ExplicitPolicy](src/Core/ExplicitPolicy.cs) → [Routing](src/Desktop/Proxy/Routing.cs) |
| 如何读入和保存节点 | [NodeFile](src/Core/NodeFile.cs) · [PersonalNode](src/Core/PersonalNode.cs) · [LocalStore](src/Runtime/LocalStore.cs) |
| 游戏页能证明什么 | [Coexistence](src/Desktop/Proxy/Coexistence.cs) · [GameSocketTable](src/Runtime/GameSocketTable.cs) · [GamePanel](src/Desktop/GamePanel.cs) |
| 怎样复核离线行为 | [Specs](tests/Specs) · [样例数据](fixtures) · [编译与测试](README.md) |

## 本轮相关代码

- 0.13.0 · [存储检查点](src/Runtime/StoreCheckpoint.cs) · [本机资料库](src/Runtime/LocalStore.cs)
- 0.14.0 · [应用分流](src/Core/AppPolicy.cs) · [下载客户端](src/Cli/AppFetch.cs)
- 0.15.0 · [清单规则](src/Core/CurlBatchPolicy.cs) · [批次执行](src/Desktop/Proxy/CurlBatch.cs) · [拖放入口](src/Desktop/CurlDrop.cs)
- 0.16.0 · [会话客户端](src/Runtime/SessionClient.cs) · [地址处理](src/Core/SessionAddress.cs) · [PowerShell 接入模块](scripts/LocalProxy.psm1)。模块需要与同版本的 Core.dll、Runtime.dll 放在同一目录。
- 0.17.0 · [标准入口](src/Desktop/Proxy/StandardGate.cs) · [单进程授权](src/Desktop/Proxy/StandardGrant.cs) · [分流测试](tests/Specs/StandardPolicyTests.cs)。目标已经收到的请求无法靠撤销追回。普通 HTTP 代理客户端无法据旧地址确认当前监听者的身份。
- 0.18.0 · [代理身份](src/Desktop/Proxy/ProxyIdentity.cs) · [客户端提示](src/Core/EntryCare.cs) · [状态测试](tests/Specs/EntryCareTests.cs)。客户端需验证独立证书和公钥，禁用自动回退。服务端无法确认客户端是否实际执行了校验。
- 0.19.0 · [独立窗口](src/Desktop/EdgeCard.cs) · [进程归属](src/Desktop/Proxy/EdgeProcess.cs) · [请求与计数](src/Core/EdgeConnect.cs)。入口收到目标返回的字节可能只是 TLS 警报，不能据此认定页面成功。
- 0.20.0 · [版本配对](src/Core/EdgePair.cs) · [进程核对](src/Runtime/LocalBus.cs) · [资料导入](src/Runtime/LocalStore.cs)
- 0.21.0 · [预演入口](src/Cli/PacRehearsal.cs) · [Windows 解析](src/Cli/WinPac.cs) · [接收端验证](src/Cli/WinPacTransport.cs)
- 0.22.0 · [分流判断](src/Core/ClientPac.cs) · [应用授权](src/Desktop/Proxy/ClientPermit.cs) · [客户端实验](src/Desktop/ClientPacSuite.cs)
- 0.23.0 · [连接判断](src/Core/SessionConnect.cs) · [入口授权](src/Desktop/Proxy/SessionEntry.cs) · [双客户端实验](src/Desktop/SessionEntrySuite.cs)
- 0.24.0 · [命令行](src/Cli/PacBuild.cs) · [规则编译](src/Core/StaticPac.cs) · [模板](src/Core/static-pac.js) · [回归测试](tests/Specs/StaticPacTests.cs)
- 0.25.0 · [集成说明](scripts/pac_transport/README.md) · [分发组件](scripts/pac_transport/lp_pac.py) · [回执核对](scripts/pac_transport/__init__.py) · [回环测试](scripts/verify-25.py)
- 0.26.0 · [判定模块](scripts/pac_transport/uu.py) · [集成说明](scripts/pac_transport/README.md) · [更新与撤销测试](scripts/verify-26.py)
- 0.27.0 · [启动与恢复模块](scripts/LocalLifecycle.psm1) · [接入说明](scripts/LocalLifecycle.md) · [独立回环测试](scripts/verify-27.ps1)
- 0.28.0 · [诊断与恢复说明](scripts/LocalLifecycle.md) · [中断与恢复测试](scripts/verify-28.ps1)
- 1.0.0 · [宿主接入](scripts/LocalProxyHost.md) · [三项服务回环验证](scripts/verify-100.ps1)

## 容易混淆的行为

- 已保存节点使用固定端口时，应用认证可以跨重连保留。随机端口仍按次更新。离线更换密码后，原认证失效。
- 普通组故障时，只有专用线路仍可独立验证且共享状态可靠，专用组才可能继续工作。目标站验证成功也只说明该目标当时可达。
- 规则预览、实验回放与实际代理入口分开实现。看到进程或套接字只能证明相应的观测事实。真实游戏动态放行保持关闭。
- [PoolLab](src/PoolLab) 是合成实验。常规复核可以只构建解决方案、运行 Specs，无需导入真实资料、修改系统代理、启动桌面会话或登记 MCP。

## 快照范围

保留解决方案引用的五个源码项目、一个测试项目和依赖锁文件。源码和 Specs 与交付源码包逐文件一致。公开版对 [policy.json](fixtures/policy.json) 中的 `SPECIAL`、`CONTENT` 两组做了示例化，并同步更新 [explicit.csv](fixtures/explicit.csv)。规则数量、优先级与动作保持原样。不要用示例域名推断私人环境的实际分流。

快照不包含历史版本复验工具、旧测试基线、打包与维护脚本或私有环境说明。若反馈问题，请写明提交号、文件与行号、预期行为、实际行为和验证条件，并区分代码推断与实测结果。请勿提供真实凭据、节点或个人日志。
