# LocalProxy

**0.14.0 · Windows x64 · .NET 10 · 个人自用源码快照**

我想让桌面、命令行和 AI 助手管理同一个本机代理会话，同时给游戏和加速器留出原来的网络路径。这个仓库让不同的 AI 和人能对着同一版代码讨论问题。项目由 AI 协助开发和测试，代码里的工程名仍叫 `DshProxy`。

**第一次来看代码？** 从 [审阅指南](REVIEW.md) 开始。里面有入口文件、请求经过的模块和本版已知限制。

## 这个版本能做什么

- 通过 WPF、CLI 或本地 MCP 管理代理会话。Hysteria2 节点需要自行提供。
- 向明确配置过的应用提供带认证的本机 HTTP CONNECT 入口。目标限域名的 HTTPS 443。
- 普通流量和专用流量有各自的选路与失败处理。切换线路后，已有长连接可能继续使用旧线路。
- 没有配置此入口的游戏继续使用原生网络路径。没有全机透明接管，也不保证 UU 已接管游戏。已经进入代理的连接无法转交给 UU。

- 资料库暂时不可读时仍能断开。保存中断后可核验版本再恢复。已保存节点搭配固定端口可保留应用认证。
- 随包的 fetch 客户端在新连接建立前选择原生、通用、专用或拒绝。普通浏览器不会自动接入。

[查看版本变化](CHANGELOG.md)

## 在 Windows 上编译与测试

安装 [Windows x64 .NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)，具体版本见 [global.json](global.json)。在仓库根目录用 PowerShell 执行下列命令。首次还原可能访问 NuGet。

```powershell
dotnet restore DshProxy.slnx --locked-mode
dotnet build DshProxy.slnx -c Release --no-restore
dotnet test tests/Specs/Specs.csproj -c Release --no-build --no-restore
```

本次发布从独立目录构建，使用本地依赖缓存。Release 构建 0 警告、0 错误，Specs 930 项通过，无跳过。以上结果覆盖这份快照的自动化测试，未验证公网质量、长时间运行或真实游戏加速。

这里提供可编译的源码与测试。运行真实代理另需匹配的 Mihomo 内核与用户自己的配置。请保留内核身份校验。

## 快照和维护范围

- 仅包含 0.14.0 解决方案、测试、必要的示例数据和公开说明。两组分流样例中的 12 个域名已替换为示例域名，见 [审阅指南](REVIEW.md#快照范围)。
- 不含真实节点配置、运行日志、私有提交历史、内部审查报告或安装包。本仓库保留已验收版本的公开快照。
- 个人实验项目，不提供技术支持、更新承诺或生产可用性保证。暂不接收外部贡献。
- 项目自有代码暂未授予开源许可。第三方组件沿用各自许可，见 [第三方声明](THIRD_PARTY.md)。
