# 嵌入已有 Python 分发宿主

只需 Python 标准库，验收使用 Python 3.12。把本目录放在宿主的受信任模块路径下。单独导入 `lp_pac.py` 也保留原有字节接口。模块不读取配置、不安装、不监听、不启动进程、不写访问日志。只有宿主明确提交已接收连接才会按需建立工作线程。

~~~python
from pac_transport import PacService, verified_body

# result 是可信编译器 pac-build --port N --json 的二进制输出回执。
# pins 由宿主从独立审批材料取得。不得从待加载文件或回执中生成。
if result.returncode != 0:
    raise ValueError("PAC build failed")
body = verified_body(result.stdout, approved=pins, port=N, overlay=False)
service = PacService(body, pins, desktop=None)
~~~

- 使用补充规则时明确传 `overlay=True`。已持有原始静态 bytes 的宿主也可直接调用 `accepted(body, pins)`。pins 为 1 至 16 个完整 SHA256 十六进制字符串组成的 set 或 frozenset。仅接受批准的同模板静态字节，限 65,536 字节。回执摘要用于核对完整性，不提供批准。
- 每个宿主保留一个实例。在既有来源控制之后、读取 HTTP 或派发线程之前，调用一次 `service.submit(conn)`。传未读取、默认关闭行为的 IPv4 已连接 TCP 套接字。返回值仅表示接纳，拒绝也由库关闭连接。宿主不再读取、关闭或转给其他处理器，停用这两条路径的原访问日志。不要扩大监听范围。
- 仅 GET，路径 `/proxy.pac` 与 `/mobile.pac` 可无查询或携带单个 10 或 13 位十进制 `?v=` 参数。只有前者且真实对端恰为 127.0.0.1 可调用可信、限时、线程安全的 `desktop(static_bytes) -> bytes`。回调只能在受保护判断之后的锚点插入内容，返回完整正文，异常回到静态。其他对端取原始模板。只有手机路径从套接字本地 IPv4 替换唯一地址，不读取 Host 或附加桌面数据。回环接收地址仍选桌面列。
- 桌面对端和其他来源分别限 16 与 4 个连接，满额直接关闭。头部上限 8 KiB，读取和发送各限 2 秒。每个连接最多响应一次。成功含 `Cache-Control: no-cache` 和 `X-LocalProxy-PAC: 2`。标记不能证明客户端出口或缓存已刷新。
- 更新前重新验证并调用 `service.update(next_body, next_pins)`。失败保留原正文，不会撤销缓存或已发送内容。停止接纳后由宿主在工作线程外调用 `service.close()`。它关闭自有连接、等工作线程退出，不关闭宿主监听。`wait=False` 仅发起关闭，不能终止卡住的回调。
