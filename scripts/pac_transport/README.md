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

## 逐帧接入 UU 兼容决策

`pac_transport.uu` 只处理宿主主动提交的证据，在内存里构造文件候选和桌面正文。没有监控、定时器、文件访问、网络请求或系统修改。保留原来的单一采集和发布方。宿主核实实例、驱动和 TCP 归属后按原节奏调用，不取游戏名、游戏目录或用户进程清单。下例的 `host` 是接入方已有能力的简写，库不附这些外部操作。

~~~python
from pac_transport import PacService
from pac_transport.uu import UuGate, Binding, Provider, Refresh, EMPTY_PAYLOAD
from threading import Lock
from time import monotonic_ns, time_ns

gate = UuGate(approved_paths=approved, **approved_groups)
clock_lock = Lock()

def call(method, *args, **kwargs):
    # 同一进程内先串行取时再调用纯判断，外部 I/O 始终在锁外。
    with clock_lock:
        return method(*args, **kwargs, mono_ms=monotonic_ns() // 10**6,
                      wall_ms=time_ns() // 10**6)

service = PacService(body, pins, desktop=lambda b: call(gate.desktop, b))

def one_round(host):
    # 由唯一发布者调用。异常、退出或关停的处理见下文。
    ticket = call(gate.begin, host.verified_binding())
    if ticket is None:
        return call(gate.status)
    frame = host.capture_now()
    if frame is None:
        return call(gate.cancel)
    c = call(gate.offer, ticket, **frame)
    if c is None:
        return call(gate.status)

    # 宿主在需要时原子发布候选，读取当前文件、当前内核及提供者。
    changed = host.stage_if_needed(c.payload)  # 严格布尔，有写入即为 True
    h1, pre = host.read_source_sha256(), host.read_provider()
    # 仅已证明可沿用时传 None。超时或失败须撤销，绝不能当作沿用。
    must_put = (c.needs_refresh or changed is not False or
                host.last_confirmed != (c.sha256, pre))
    ack = host.refresh_existing_provider() if must_put else None
    if must_put and not isinstance(ack, Refresh):
        return call(gate.cancel)
    post, h2 = host.read_provider(), host.read_source_sha256()
    s = call(gate.confirm, c, round_id=c.round_id, generation=c.generation,
             file_before=h1, file_after=h2, before=pre, refresh=ack, after=post)
    host.last_confirmed = ((c.sha256, post) if s.file_confirmed and
                           s.round_id == c.round_id else None)
    return s
~~~

- 每次进程启动重建一个 gate。首次核对静态正文和批准摘要后再挂接服务。用单个写入者串行执行整轮采集、发布与撤销，禁止并行写文件或乱序确认。库有内部锁，可并发读。上例短锁避免多线程在锁外取时后乱序进入。回调只合成正文，绝不等待采集或刷新。时钟为整数毫秒，单调值和 UTC Unix 时间分别提供。初次校准偏移，倒退或偏移变化超过 1000 ms 时当次失效。当前单调秒受阻，恢复后新轮重新确认。
- `Binding(engine, workdir, source, provider)` 的四个非空标识分别绑定已核实的内核实例、工作目录、唯一文件和提供者。每次读取与刷新都须独立核实，禁止只看端口、进程名、路径文字或照抄首轮值。输入 `frame` 必须在 begin 后新采集，包括 `verified=True`、`instance`、`generation`、`node`、`driver`、`paths`、`tcp`。实例包含启动代次，节点是可辨别切换的标签。更换实例或节点时正整数代次递增，地址变化由组件自动处理。驱动和激活标志只收布尔值。采集不全或归属存疑要撤销，不能传上次缓存。
- `approved` 和当帧 `paths` 为宿主核准的 UU 绝对盘符程序路径及其中确实在跑的子集，最多 32 个。候选按批准大小写去重排序，仅产生无域名加完整路径的 Classical 文本行，UTF-8、LF、无 BOM。无中继、无驱动仍可核实程序层。核实停用时由宿主撤销并按既有权限发布、刷新、检查 `EMPTY_PAYLOAD` 的单行占位。库不移除已加载的文件规则。
- `tcp` 为本帧仅属于 UU 的 (数字地址字符串, 整数端口) 列表，最多 4096 对。取得数字地址前排除 53、80、443、853、8764 以及不合法端口，IPv4 映射地址折算后过滤，去重排序保留前 256 个。主机规则只匹配地址。采集时的端口过滤不能把 PAC 限定到某个端口、程序或域名。共享同一数字地址的应用可能一起受影响。
- `approved_groups` 允许四个可选键 `compat_hosts`、`compat_suffixes`、`relay_hosts`、`relay_suffixes`，每组最多 32 条，省略为空。每帧只可交同名子集，不继承上帧。前两组需已核实实例，后两组还要求驱动、有效中继及本帧 `relay_active=True`。更换游戏立即重新判定，未核实清空。小写 ASCII 完整标签，兼容后缀仅三标签，中继后缀仅二或三标签的 com、net、org。精确项仅二或三标签，test 限合成试验。两类范围不可交叉。宿主审批必须独立核实域名归属和公共后缀，禁用共享托管根和大范围条目。内置检查含保护域及其父子、常见共享根和格式限制，不带完整公共后缀库。
- `host.read_provider()` 返回 `Provider(binding, vehicleType, behavior, count, updated_ns, format=fmt)`，对应 File、Classical、实际条数、带时区的 updatedAt 精确转为 Unix 纳秒、TextRule。保留小数第七位，不能用本机当前时间代替。若只有六位微秒的日期库，可先将整秒按时区转整数秒，再加小数部分右补零至九位后的整数。刷新返回 `Refresh(已复核的绑定, 实际状态码)`。必须 204、更新时间严格前进、条数符合、候选代次一致、刷新前后文件实读 SHA256 都相符。只有上次已确认且本轮相同来源、相同文件、两次完整元数据都未变才允许省刷新。
- **自动载入也会推进时间。** 写文件后即使没有 PUT，内核也可能因文件变化推进 updatedAt。同数量替换同样可能触发，显式刷新后还可能再推进一次。
  即使 `needs_refresh=False`，只要本轮写过文件或 pre 与上次成功 post 不同，核实同一来源后仍须重新 PUT 并再次读取。不能用推进时间或数量证明逐条载入。host.last_confirmed 初始为 None，异常、撤销、失败和绑定变化时清空。未经批准的来源变化直接撤销。
- 仅接受对应候选原件且 `s.round_id == c.round_id` 的成功。状态 `s.mode` 为 active（存在数字中继）、process（程序层，可能有独立实例例外）、off、pending、expired、cancelled、conflict、invalid、clock 或 load_failed。检查 `file_confirmed`、`assurance`、`count` 和超限丢弃数 `overflow`。常规提供者没有加载后摘要，保留 `engine_sha256=None` 和 `engine_digest_unavailable`。文件与刷新证据不能证明内核逐行生效。只有独立原生摘要确实匹配才可标记 `engine_digest_matched`。
- 没有可用的本轮证据时仅给静态。采集异常、撤销、退出时立刻 `call(gate.cancel)`，停止提交旧轮。宿主处理占位刷新或已批准的回退并单独记录结果，失败要报告可能残留。绝不把异常、超时或失败的刷新编码为 None。若在免刷确认时发现二次读数漂移，先撤销再于新轮完整刷新，不在原轮重新签发。对已发出的回包、旧缓存、既有连接和内核文件，cancel 无追溯能力。
- 新版本号取 `call(gate.status).version`，由宿主决定何时更新既有桌面 URL。门限从 begin 起五秒，到点即失效。语义变化立即撤销旧正文，跨上轮截止的待确认帧作废。截止时新开轮次仍有完整五秒。相同语义仅靠新证据续期，满 90 秒后由新确认换版，正文内绝对有效窗 120 秒。重复 GET 不续期。不要缓存回调结果或把例外拼到手机模板。Windows 可能在旧 URL 继续使用旧决策，甚至新会话也可能复用。

## 1.0 本地分发回执

已有宿主可在同一可信进程、同一门和时钟下核对刚从桌面路径收到的完整响应。响应须与当前服务实例绑定，直接通过本地套接字收取，不能走系统代理、请求重定向或复用旧缓存。先限制超时、头和正文长度，拒绝重复标记及长度不符。不要把正文、地址或版本参数记入日志。

~~~python
from pac_transport.receipt import desktop_reply

reply = desktop_reply(static=body, approved=pins, gate=gate,
                      mono_ms=now_mono, wall_ms=now_wall,
                      code=response_status, tag=single_generation_header,
                      body=received_bytes)
~~~

body 是同版编译器经 verified_body 及独立批准摘要确认的静态字节。gate 必须是实际分发用的 UuGate。tag 取 X-LocalProxy-PAC 的唯一字符串值。只接受 200、代际 2 和当前有效的完整预期正文。读回不会续签，超过原采集时限按静态判断。若采集跨越发布或撤销，保守视为未通过，不能因此重启仍在的服务。资料不全给 Unknown，确定不符给 Failed。外部脚本无法证明当前临时段时同样保持 Unknown，不能去掉未知片段后放行。仅将回执分类给宿主，服务归属和当前写权仍需独立核实。
