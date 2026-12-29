# Linux 进程分流与 UU 加速

## 选择入口

普通浏览器沿用主代理 `127.0.0.1:10809`。在桌面「进程与 UU」页点「离线实测」，可以核对 HTTP、SOCKS5 和域名优先级。要走 UU 的游戏，先在 UU 电脑版选择对应游戏，开启路由模式，再从同一页面启动 UU 版 Steam。

| 目的 | 命令 | 如何判断 |
|---|---|---|
| 实测进程规则 | `localproxy process --test` | 临时内核将请求发给本机测试端，显示逐项结果 |
| 预览单个目标 | `localproxy explain example.org --process aria2c` | 只计算规则，不检查实际连接 |
| 启动下载器 | `localproxy run --route auto -- wget https://example.org/` | 按实际可执行文件选择入口 |
| 检查加速范围 | `localproxy uu` | 看进程所在网络和经 UU 网卡的连接数 |
| 打开游戏客户端 | `localproxy uu steam` | 验证 Steam 客户端和网页进程都在 UU 网络 |
| 单测商店线路 | `localproxy uu probe` | 在嵌套的 Steam 沙箱请求商店的公开 robots.txt |

## 主代理怎样识别程序

1. 先匹配 AI 保护、私网、Steam、国内站点等原有规则。已命中这些规则时，内核通常无需再查进程。
2. 对仍未分类的流量，17891 指定下载组，17892 默认直连。这两个入口只接受本机的 HTTP 和 SOCKS5 TCP 连接，共用 10809 内核。
3. 普通入口在确有需要时用 Mihomo 的 `strict` 模式匹配下载器与游戏的精确文件名。Steam、Wine、Proton 和脚本解释器不做整进程直连。未识别的请求走网页组。
4. `run --route auto` 在启动前解析实际文件名。也支持 `wine 游戏.exe`、`proton run 游戏.exe` 和 `proton waitforexitandrun 游戏.exe`。不搜索任意参数，不把通用启动器当成游戏。未知程序使用 10809。专用入口无法核对归属时停止启动。

离线实测需要本机 Mihomo 和 `/usr/bin/curl`。它在临时目录生成不同文件名的测试客户端。内核所有下一跳都指向回环地址，包括原本会直连的目标。不会读取真实节点、登录游戏或修改服务。按程序名匹配用于选路，不能验证程序签名。应用若忽略代理环境变量或自发 UDP，请使用合适的原生网络入口。

## UU 如何接管游戏

支持当前用户安装的 Steam Flatpak、WE-Proton 和 `shorin-proton-wrapper`。默认使用 `~/.local/share/uu-windows/` 下的 `prefix` 和 `bin/shorin-proton-wrapper`，以及当前用户的运行目录。需要可用的 `ip`、`dbus-run-session` 和 `/usr/lib/flatpak-portal`。本项目不包含 UU、Steam 或游戏。

- 先正常退出普通 Steam。开着的客户端会复用原网络，程序不会代为退出或强杀它。
- 在 UU 中选定游戏，开启路由模式。从面板或 `localproxy uu steam` 启动 Steam，再启动游戏。普通启动器和第二层沙箱可能使用不同网络，因此启动时把专用会话总线和 Flatpak 门户一起放进 UU 网络。它们随此轮 Steam 退出，不替换桌面服务。依赖桌面总线的通知或外部链接可能受限。
- 非 Flatpak 的原生游戏可以用 `localproxy run --route uu -- 游戏命令`。调用方保留自己的启动参数和兼容环境。进入前后均检查网络，清除该子进程继承的代理变量。普通桌面及 10809 不受影响。
- 想回到普通 Steam，正常退出 UU 版后再从普通 Steam 图标启动。切换 UU 目标只影响新路由，旧连接可能要等游戏自然重连才更新。程序不会替用户更改加速目标、登录账号或付费。

## 看懂检测结果

「网络内 / 总进程」显示与 UU 同网络的进程数。KARDS 等游戏可能把主线程改名为 GameThread，检查时会结合 Wine 实际启动的 Windows 可执行文件识别，不把其他 GameThread 计入。

「经 UU / 总连接」只统计匹配到的进程在该网络里持有的已连接 TCP 和 UDP 套接字。关联套接字编号、源地址和内核当前路由，只有源地址属于 UU 且目标路由也指向 UU 网卡时才算命中。IPv4、映射地址和 IPv6 都参与检查。不会把启动器在网络内、网卡总流量增长或单一商店测试当成游戏实测。空闲、未连接的 UDP、短连接和权限限制可能导致漏计。一次快照无法推断整局延迟。

检查命令支持 `--json`，只输出汇总。连接地址、命令行和账号信息不会写入报告。状态仅按需检查，不新增常驻进程扫描器。商店测试只反映当前 UU 对 Steam 商店的选路，加速其他游戏时该测试可能未命中。

## 可选的独立中继

为新配置调用 `apply_process(config)`，再按需调用 `apply_listeners(config)`。使用 `game_port` 时只允许独立的本机 SOCKS5 端口，不得回指代理入口。它只处理适用的 TCP 连接，不代表 UU 路由模式已启用。中继用法见 [安装与恢复](README.md)。
