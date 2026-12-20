namespace DshProxy.Runtime;

/// <summary>
/// 单帧流量计量读数。速率单位为字节每秒，仅在可跨段计量时给出；Gap 为真表示本帧与上一帧之间不可跨段计量。
/// 累计字节为计量器在当前有效段内累计的字节数，不含跨段流量，饱和到 long.MaxValue。
/// </summary>
public sealed record TrafficReading(double? DownRate, double? UpRate, long DownBytes, long UpBytes, bool Gap);

/// <summary>
/// 纯内存进程流量计量器。样本由外部推入（单调毫秒），不做任何 I/O、定时或后台采样。
/// 首个样本只建立基准（速率为空、累计为 0）；正常间隔按字节差除以秒数计速率。
/// 换代、时间不增、任一计数回退、间隔大于 30000ms 或调用 Break() 后的下一帧标记 Gap=true、速率为空、
/// 不加跨段流量并保留之前累计，同时以该帧作为新段基准。负数参数抛 ArgumentOutOfRangeException 且不污染状态。
/// </summary>
public sealed class TrafficMeter
{
    private const long MaxGapIntervalMs = 30_000;

    private readonly object _gate = new();
    private bool _hasSample;
    private bool _breakPending;
    private long _lastDown;
    private long _lastUp;
    private long _lastStampMs;
    private long _lastGeneration;
    private long _downTotal;
    private long _upTotal;

    public TrafficReading Push(long down, long up, long stampMs, long generation)
    {
        if (down < 0) throw new ArgumentOutOfRangeException(nameof(down), down, "累计下行字节不能为负。");
        if (up < 0) throw new ArgumentOutOfRangeException(nameof(up), up, "累计上行字节不能为负。");
        if (stampMs < 0) throw new ArgumentOutOfRangeException(nameof(stampMs), stampMs, "时间戳不能为负。");
        if (generation < 0) throw new ArgumentOutOfRangeException(nameof(generation), generation, "代次不能为负。");

        lock (_gate)
        {
            if (!_hasSample)
            {
                var firstGap = _breakPending;
                _hasSample = true;
                _breakPending = false;
                _lastDown = down;
                _lastUp = up;
                _lastStampMs = stampMs;
                _lastGeneration = generation;
                return new TrafficReading(null, null, _downTotal, _upTotal, firstGap);
            }

            var gap = _breakPending
                || generation != _lastGeneration
                || stampMs <= _lastStampMs
                || down < _lastDown
                || up < _lastUp
                || stampMs - _lastStampMs > MaxGapIntervalMs;
            _breakPending = false;

            if (gap)
            {
                // 该帧作为新段基准；保留之前累计，不加入跨段流量。
                _lastDown = down;
                _lastUp = up;
                _lastStampMs = stampMs;
                _lastGeneration = generation;
                return new TrafficReading(null, null, _downTotal, _upTotal, true);
            }

            var downDelta = down - _lastDown;
            var upDelta = up - _lastUp;
            _downTotal = SaturatingAdd(_downTotal, downDelta);
            _upTotal = SaturatingAdd(_upTotal, upDelta);
            var seconds = (stampMs - _lastStampMs) / 1000d;
            _lastDown = down;
            _lastUp = up;
            _lastStampMs = stampMs;
            return new TrafficReading(downDelta / seconds, upDelta / seconds, _downTotal, _upTotal, false);
        }
    }

    /// <summary>标记下一帧为断点（Gap=true），不改变已有累计与基准，直到下一帧到来。</summary>
    public void Break()
    {
        lock (_gate) _breakPending = true;
    }

    /// <summary>完全清零：累计、基准与待处理断点全部复位，下一次 Push 按首个样本处理。</summary>
    public void Reset()
    {
        lock (_gate)
        {
            _hasSample = false;
            _breakPending = false;
            _lastDown = 0;
            _lastUp = 0;
            _lastStampMs = 0;
            _lastGeneration = 0;
            _downTotal = 0;
            _upTotal = 0;
        }
    }

    private static long SaturatingAdd(long total, long delta)
    {
        var room = long.MaxValue - total;
        return delta > room ? long.MaxValue : total + delta;
    }
}
