# LocalProxy Linux 1.2

桌面、命令行和只读 MCP 共用一个服务状态。Linux 端沿用仓库的分流表、PAC 脚本和已配置的 Mihomo。管理窗口用 Qt 6，关闭后不留托盘进程。启动窗口不会启动第二个代理。

## 日常使用

先看桌面「LocalProxy 分流」的概览，或运行 `localproxy status`。**10809 已启用分流时，沿用现有入口即可。** 新应用可以设置 HTTP 或 SOCKS5 代理。SOCKS 客户端优先选择代理端解析域名。应用必须实际使用代理才会分流。

嘉立创国内站、登录、PCB、ERP、下单助手、立创商城和 EDA 走直连。规则匹配 `jlc.com`、`jlc-erp.com`、`sz-jlc.com`、`szlcsc.com`、`lceda.cn` 及其子域名。国际站 `jlcpcb.com` 和 `lcsc.com` 保持原有选路。可用 `localproxy explain passport.jlc.com` 核对。切换规则后，新连接会使用新线路。

| 本机入口 | 用途 |
|---|---|
| 127.0.0.1:10809 | 主代理。按域名、私网、应用身份和默认策略选路。 |
| 127.0.0.1:17891 | 下载专用。已有域名或私网规则未命中的流量进入下载组。 |
| 127.0.0.1:17892 | 游戏专用。已有规则未命中的流量直连。 |
| 127.0.0.1:17890 | 可选的独立测试代理，默认关闭。 |

后三个入口中，17891 和 17892 共用主进程，不增加内核。17890 仅在启动独立模式后运行。回环代理无密码，本机其他进程也可能使用。没有开放局域网、TUN 或 DNS 劫持。这几个代理入口无法接管忽略代理的游戏 UDP。UU 游戏模式单独使用现有的隔离网络。

- **节点与线路** 只显示编号、协议、IP 版本、最近的延迟和可用性。测速访问 ChatGPT 的公开 robots.txt，结果为延迟，不能代表下载带宽。选择节点前先预检。网页和 AI 切换后会额外用真实请求验证，失败时尝试恢复旧选择。手动选择影响当前会话，返回“自动选择”恢复自动选线。节点与凭据仍由源配置提供。
- **概览** 展示当前连接的规则类型、应用类别和去向，按组计数，不保留浏览历史。流量为内核累计，包含专用入口。智能助手六个域名后缀始终优先且不允许回退直连。Steam 商店、社区走网页组，特定国内下载入口直连。未使用 GeoIP 库，未列出的国内 IP 无法靠地域自动识别。
- **分流查询** 用裸域名和可选程序名预测普通入口的 TCP 路由，不证明某个进程已被系统识别。Wine、Proton 和系统权限都可能影响进程名。需要确定行为时优先使用专用入口。详见 [进程规则](PROCESS.md)。
- **进程与 UU** 可离线实测进程识别，或检查真实游戏连接。UU 电脑版开启路由模式后，可在这里启动 UU 版 Steam。先退出普通 Steam，切换加速目标后要等新连接建立。详见 [接入与验收](PROCESS.md)。
- **工具与恢复** 可以检查本机配置、通过主入口测试 OpenAI HTTPS 或恢复旧配置。探测只核对未登录时的 HTTP 401，不发送登录令牌。面板最小化时暂停轮询。

## 命令行

```sh
localproxy status --json
localproxy dashboard
localproxy check
localproxy probe
localproxy speed all
localproxy select LP-WEB auto
localproxy explain example.org --process aria2c
localproxy process --test
localproxy uu status
localproxy run --route download -- curl -I https://example.org
```

`run` 默认使用 main，也可选 auto、download、game、secondary，仅为子进程设置代理变量。选择 uu 时会把原生游戏放进已确认的 UU 网络。`localproxy mcp` 提供标准输入输出的只读 status 和 explain_route(domain)，不登记到其他应用，不允许通过 MCP 写配置或切换节点。管理接口使用当前用户私有目录下的 Unix 套接字，调用时核验对端 PID 和 UID，不开网络控制端口。同一用户运行的软件仍可能访问该接口。

## 浏览器没有走代理时

先确认 `localproxy status` 显示 10809 可用，再核对浏览器是否真正使用它。支持 Cobalt 启动参数的 Edge Flatpak 可以在 `~/.var/app/com.microsoft.Edge/config/edge-flags.conf` 中单独加入一行 `--proxy-server=http://127.0.0.1:10809`，完全退出 Edge 再启动。保留其他启动参数，已有代理参数时先检查冲突。恢复时只移除本行并重启浏览器。安装程序不会替你修改浏览器或桌面代理。

## 自动恢复

需要已部署的用户服务和 `localproxy-guard.timer`。约每分钟检查一次主进程身份、监听套接字、SOCKS 握手，并分别测试 ChatGPT 和 OpenAI API。单项失败会显示告警。双站同时失败或代理失效会在间隔 6 秒后重试，连续三轮失败才自动回滚。主动停止时保护暂停。端口归属异常或外部改动使配置摘要不一致时，保护不会抢占或覆盖。

升级未完成时，独立守护优先恢复升级前已验收的分流配置。正常运行期间断网回滚会恢复最初的配置并重启服务，连接可能短暂断开。该机制不能修复运营商断网或所有节点同时不可用。

- 手动恢复请在桌面面板确认操作，或运行 `localproxy rollback`。
- 面板不可用时可执行 `python3 -I -B ~/.local/share/localproxy-linux/guard/guard.py rollback`。
- 查看定时器请执行 `systemctl --user status localproxy-guard.timer`。
- `~/.local/state/localproxy-guard/` 下的配置备份含凭据，仅限本机当前用户使用。请勿上传或复制到仓库。

回滚后网络稳定时，可在「工具与恢复」点「重新启用分流」，或运行 `localproxy resume`。请先停止 17890 独立代理。只有当前文件和原备份相同、候选内容与上次验收记录完全一致、原回滚保护可用时才允许切换。先在 17890、17991 和 17992 试跑，再热加载主入口，复核实际规则、入口和外网可达性。如果配置有其他改动会停止，不会原地覆盖。该操作只能手动发起。

## 独立测试与游戏中继

`localproxy start` 启动独立代理，`localproxy probe --secondary` 测试它，`localproxy stop` 只停止独立代理。它使用内存配置、只读源目录、两个 Go 调度线程及 64 MiB 内存软目标。没有第二个常驻管理进程。退出面板不等于停服。

如有可信、独立出站的本机 SOCKS5 游戏中继，可在独立代理已关闭时运行 `localproxy start --game-socks 端口`。先验证无密码 SOCKS5 握手，再让需要中继的游戏单独使用 17890。明确的域名与私网规则优先。此时未分类的 TCP 流量都可能进入该中继，请勿给其他应用共用。禁止使用回指 LocalProxy 的中继。不会修改主代理节点、自动启动加速器或声明已由 UU 接管。

`localproxy pac --existing` 导出原版桌面兼容 PAC，指向 10809，部分请求绕过内核，未分类网站允许代理故障后直连。`localproxy pac` 导出指向 17890 的独立 PAC。只在支持本地 PAC 文件的应用中手动启用。

## 安装和验证

面向 Linux、Python 3.11+、systemd 用户会话。使用已有的私有目录 `~/.config/localproxy-source`，其中应有当前用户自己的 `mihomo` 和 JSON 格式 `config.yaml`，端口为 10809。只支持指定的 Hysteria2 和 TLS VLESS 节点结构。传输层证书设置保持源配置原值，`check` 会提示跳过校验的节点。工程不附带内核、账号或连接配置。

```sh
python3 -I -B linux/install.py
~/.local/bin/localproxy selftest
python3 -B -m unittest discover -s linux/tests -v
```

安装时如有 g++、pkg-config 和 Qt6Widgets 会构建原生窗口，否则使用功能有限的 kdialog。更新用 `linux/install.py --upgrade`，原应用目录保留在用户数据目录。安装器只安装应用与桌面入口，不会接管现有服务。主入口的受管升级仅适用于已经部署保护、具备原始备份且运行旧版分流的机器。先更新独立 guard.py，再运行 `python3 -I -B linux/managed.py` 进行临时端口预演。带 `--apply` 会预演、热加载和验收，需要由独立于当前连接的 systemd 用户任务执行。

可选 Node.js 用于 PAC 测试，本机 Mihomo 用于回环测试。Qt 窗口测试见 `linux/tests/desktop_smoke.cpp`。卸载应用前先恢复原代理、清理相关应用的代理设置，按需停用单独安装的守护定时器，再运行 `python3 -I -B ~/.local/share/localproxy-linux/app/linux/install.py --remove`。仅移除应用不会删除保护程序、旧配置备份和导出的 PAC。
