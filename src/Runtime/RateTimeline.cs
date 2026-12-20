namespace DshProxy.Runtime;

/// <summary>单个速率曲线点。Down/Up 为字节每秒；null 表示断点或该单项无效。</summary>
public readonly record struct RatePoint(long StampMs, double? Down, double? Up);

/// <summary>
/// 纯内存代理流量速率曲线，单线程使用。最多保留最近 60 个点，不做任何 I/O、定时或后台采样。
/// 非递增时间戳会清空曲线并写入当前双空断点；Gap 或相邻间隔超过 30000ms 写入双空断点；
/// NaN、无穷大或负单项归一为空，有效 0 保留。
/// </summary>
public sealed class RateTimeline
{
    private const int Capacity = 60;
    private const long MaxGapIntervalMs = 30_000;

    private readonly List<RatePoint> _points = new(Capacity);
    private bool _hasLastStamp;
    private long _lastStampMs;

    /// <summary>当前曲线的只读快照；后续 Push 或 Reset 不会改变已取得的快照。</summary>
    public IReadOnlyList<RatePoint> Points => Array.AsReadOnly(_points.ToArray());

    public void Push(long stampMs, TrafficReading reading)
    {
        ArgumentNullException.ThrowIfNull(reading);

        if (_hasLastStamp && stampMs <= _lastStampMs)
        {
            _points.Clear();
            _points.Add(new RatePoint(stampMs, null, null));
            _lastStampMs = stampMs;
            return;
        }

        var isBreak = reading.Gap || (_hasLastStamp && IsTooFar(stampMs, _lastStampMs));
        var point = isBreak
            ? new RatePoint(stampMs, null, null)
            : new RatePoint(stampMs, Normalize(reading.DownRate), Normalize(reading.UpRate));

        _points.Add(point);
        if (_points.Count > Capacity) _points.RemoveAt(0);
        _hasLastStamp = true;
        _lastStampMs = stampMs;
    }

    /// <summary>清空曲线与时间基准；下一次 Push 按首个点处理。</summary>
    public void Reset()
    {
        _points.Clear();
        _hasLastStamp = false;
        _lastStampMs = 0;
    }

    /// <summary>
    /// 按实时时间戳线性映射到 0..1：区间退化为 1，越界截断到 0 或 1。
    /// </summary>
    public static double Position(long stampMs, long firstMs, long lastMs)
    {
        var span = (decimal)lastMs - firstMs;
        if (span <= 0) return 1;
        if (stampMs <= firstMs) return 0;
        if (stampMs >= lastMs) return 1;
        return (double)(((decimal)stampMs - firstMs) / span);
    }

    private static bool IsTooFar(long stampMs, long lastStampMs)
        => (decimal)stampMs - lastStampMs > MaxGapIntervalMs;

    private static double? Normalize(double? value)
    {
        if (!value.HasValue) return null;
        var rate = value.Value;
        if (double.IsNaN(rate) || double.IsInfinity(rate) || rate < 0) return null;
        return rate;
    }
}
