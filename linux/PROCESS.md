# Linux 应用分流

只处理已经发给本机代理的连接。模块不启用 TUN，不轮询进程，也不会改系统代理。应用忽略代理变量、PAC 提前直连或游戏自行发出的 UDP 流量都不会被强制接管。

## 优先级

1. 原有规则优先，包括六组 AI 保护后缀、环回和私网、Steam 商店及下载例外、国内站点。Steam 客户端没有整进程直连规则。
2. 启用专用入口后，未分类请求可由应用显式选择。仅本机 TCP，支持 HTTP 与 SOCKS5。17891 走下载组，17892 默认直连，可选择下文的游戏代理。调用方应确认这两个端口归属本次启动的内核。仅凭主端口监听无法确认。
3. 其他入口可用 Mihomo 的 `strict` 模式，在需要时匹配精确程序名。aria2c、wget 等进入下载组。战争雷霆的 aces、aces.exe 等已知游戏主程序默认直连。完整名单由 `process_report()` 提供，游戏名称参考 `src/Runtime/GameHints.cs`。不匹配 Steam、Wine、Proton、浏览器或通用脚本解释器。
4. 无法识别时，未分类请求仍走网页代理。Linux 权限、进程命名空间及 Wine 包装进程都可能影响识别。无法识别程序名时，建议需要确定路由时使用显式入口。

## 集成

对新生成的 LocalProxy 配置调用 `apply_process(config)`。需要显式入口时再调用 `apply_listeners(config)`，也可只启用后者。两者均返回新字典，不启动或安装服务。`process_explain(host, process)` 离线预测普通入口已识别给定文件名时的 TCP 选路，不能证明进程身份、实际出口或游戏加速状态。

`apply_process(config, game_port=端口)` 可选用可信的本机 SOCKS5 服务。默认关闭，启用后仅影响未分类游戏 TCP 连接和已启用的游戏入口。目标固定为 127.0.0.1，拒绝特权端口、10809、17890 至 17892 和当前配置的监听端口。请确保该服务独立出站，不会转回 LocalProxy。模块无法验证第三方服务的间接转发路径。不要将此临时节点写入源节点库。

`process_report()` 只检测 PATH 中是否有 uuplugin 或 uuaccelerator 文件，不运行它们，不报告文件路径。即使检测到，也不能证明 UU 驱动、游戏实例或加速线路有效。此模块没有移植 Windows 的 UU 动态接管功能。

## 离线测试

```sh
python3 -B -m unittest discover -s linux/tests -p 'test_process.py' -v
```
