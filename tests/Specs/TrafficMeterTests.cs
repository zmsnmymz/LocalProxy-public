using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class TrafficMeterTests
{
    [Fact]
    public void FirstSample_HasNoRatesAndZeroTotals()
    {
        var meter = new TrafficMeter();

        var r = meter.Push(1234, 5678, 0, 1);

        Assert.Equal(new TrafficReading(null, null, 0, 0, false), r);
        Assert.Null(r.DownRate);
        Assert.Null(r.UpRate);
        Assert.Equal(0, r.DownBytes);
        Assert.Equal(0, r.UpBytes);
        Assert.False(r.Gap);
    }

    [Fact]
    public void NormalInterval_UsesByteDeltaOverElapsedSeconds()
    {
        var meter = new TrafficMeter();
        meter.Push(1000, 500, 0, 1);

        var r = meter.Push(3500, 1000, 2000, 1);

        Assert.False(r.Gap);
        Assert.Equal(1250d, r.DownRate!.Value, 6); // (3500-1000)/2s
        Assert.Equal(250d, r.UpRate!.Value, 6);    // (1000-500)/2s
        Assert.Equal(2500, r.DownBytes);
        Assert.Equal(500, r.UpBytes);
    }

    [Fact]
    public void FractionalSecondInterval_ComputesRatesAndAccumulates()
    {
        var meter = new TrafficMeter();
        meter.Push(0, 0, 100, 7);

        var a = meter.Push(500, 250, 600, 7); // 0.5s
        Assert.False(a.Gap);
        Assert.Equal(1000d, a.DownRate!.Value, 6);
        Assert.Equal(500d, a.UpRate!.Value, 6);
        Assert.Equal(500, a.DownBytes);
        Assert.Equal(250, a.UpBytes);

        var b = meter.Push(650, 400, 900, 7); // 0.3s
        Assert.False(b.Gap);
        Assert.Equal(500d, b.DownRate!.Value, 6);
        Assert.Equal(500d, b.UpRate!.Value, 6);
        Assert.Equal(650, b.DownBytes);
        Assert.Equal(400, b.UpBytes);
    }

    [Fact]
    public void UnchangedCounter_ProducesZeroRate_NotGap()
    {
        var meter = new TrafficMeter();
        meter.Push(100, 100, 0, 1);

        var r = meter.Push(300, 100, 1000, 1);
        Assert.False(r.Gap);
        Assert.Equal(200d, r.DownRate!.Value, 6);
        Assert.Equal(0d, r.UpRate!.Value, 6);
        Assert.Equal(200, r.DownBytes);
        Assert.Equal(0, r.UpBytes);

        var idle = meter.Push(300, 100, 2000, 1);
        Assert.False(idle.Gap);
        Assert.Equal(0d, idle.DownRate!.Value, 6);
        Assert.Equal(0d, idle.UpRate!.Value, 6);
        Assert.Equal(200, idle.DownBytes);
        Assert.Equal(0, idle.UpBytes);
    }

    [Fact]
    public void GenerationChange_GapsAndKeepsTotals_WithoutCrossSegmentTraffic()
    {
        var meter = new TrafficMeter();
        meter.Push(100, 100, 0, 1);
        var seg1 = meter.Push(1100, 600, 1000, 1);
        Assert.Equal(1000, seg1.DownBytes);
        Assert.Equal(500, seg1.UpBytes);

        var gap = meter.Push(5100, 2600, 2000, 2); // 新一代次，计数更大也不计入
        Assert.True(gap.Gap);
        Assert.Null(gap.DownRate);
        Assert.Null(gap.UpRate);
        Assert.Equal(1000, gap.DownBytes);
        Assert.Equal(500, gap.UpBytes);

        var next = meter.Push(5300, 2700, 3000, 2); // 以换代帧为基准
        Assert.False(next.Gap);
        Assert.Equal(200d, next.DownRate!.Value, 6);
        Assert.Equal(100d, next.UpRate!.Value, 6);
        Assert.Equal(1200, next.DownBytes);
        Assert.Equal(600, next.UpBytes);
    }

    [Fact]
    public void TimeNotIncreasing_Gaps_AndNextFrameUsesThatFrameAsBaseline()
    {
        var meter = new TrafficMeter();
        meter.Push(0, 0, 1000, 1);
        var ok = meter.Push(500, 500, 2000, 1);
        Assert.False(ok.Gap);
        Assert.Equal(500, ok.DownBytes);

        var same = meter.Push(600, 600, 2000, 1); // 时间相等
        Assert.True(same.Gap);
        Assert.Null(same.DownRate);
        Assert.Null(same.UpRate);
        Assert.Equal(500, same.DownBytes);
        Assert.Equal(500, same.UpBytes);

        var back = meter.Push(700, 700, 1500, 1); // 时间倒流
        Assert.True(back.Gap);
        Assert.Null(back.DownRate);
        Assert.Null(back.UpRate);
        Assert.Equal(500, back.DownBytes);
        Assert.Equal(500, back.UpBytes);

        var next = meter.Push(900, 800, 2000, 1); // 相对上一帧 (1500,700,700)：500ms
        Assert.False(next.Gap);
        Assert.Equal(400d, next.DownRate!.Value, 6); // 200/0.5
        Assert.Equal(200d, next.UpRate!.Value, 6);   // 100/0.5
        Assert.Equal(700, next.DownBytes);
        Assert.Equal(600, next.UpBytes);
    }

    [Fact]
    public void CountRegression_GapsOnEitherCounter_AndKeepsTotals()
    {
        var meter = new TrafficMeter();
        meter.Push(1000, 1000, 0, 1);
        var a = meter.Push(1500, 1200, 1000, 1);
        Assert.Equal(500, a.DownBytes);
        Assert.Equal(200, a.UpBytes);

        var downRegress = meter.Push(1499, 1400, 2000, 1); // 下行回退
        Assert.True(downRegress.Gap);
        Assert.Null(downRegress.DownRate);
        Assert.Null(downRegress.UpRate);
        Assert.Equal(500, downRegress.DownBytes);
        Assert.Equal(200, downRegress.UpBytes);

        var ok = meter.Push(1999, 1900, 3000, 1); // 以回退帧 (1499,1400) 为基准
        Assert.False(ok.Gap);
        Assert.Equal(500d, ok.DownRate!.Value, 6);
        Assert.Equal(500d, ok.UpRate!.Value, 6);
        Assert.Equal(1000, ok.DownBytes);
        Assert.Equal(700, ok.UpBytes);

        var upRegress = meter.Push(2100, 1899, 4000, 1); // 上行回退
        Assert.True(upRegress.Gap);
        Assert.Null(upRegress.DownRate);
        Assert.Null(upRegress.UpRate);
        Assert.Equal(1000, upRegress.DownBytes);
        Assert.Equal(700, upRegress.UpBytes);
    }

    [Fact]
    public void IntervalBoundary_Exactly30000msIsNormal_LargerIsGap()
    {
        var meter = new TrafficMeter();
        meter.Push(0, 0, 0, 1);

        var edge = meter.Push(30000, 15000, 30000, 1); // 恰好 30000ms，正常
        Assert.False(edge.Gap);
        Assert.Equal(1000d, edge.DownRate!.Value, 6);
        Assert.Equal(500d, edge.UpRate!.Value, 6);
        Assert.Equal(30000, edge.DownBytes);
        Assert.Equal(15000, edge.UpBytes);

        var over = meter.Push(30001, 15000, 60001, 1); // 30001ms > 30000ms
        Assert.True(over.Gap);
        Assert.Null(over.DownRate);
        Assert.Null(over.UpRate);
        Assert.Equal(30000, over.DownBytes);
        Assert.Equal(15000, over.UpBytes);

        var next = meter.Push(30011, 15010, 61001, 1); // 相对 60001/(30001,15000)：1000ms
        Assert.False(next.Gap);
        Assert.Equal(10d, next.DownRate!.Value, 6);
        Assert.Equal(10d, next.UpRate!.Value, 6);
        Assert.Equal(30010, next.DownBytes);
        Assert.Equal(15010, next.UpBytes);
    }

    [Fact]
    public void Break_MarksNextFrameAsGap_AndKeepsPriorTotals()
    {
        var meter = new TrafficMeter();
        meter.Push(0, 0, 0, 1);
        var a = meter.Push(1000, 1000, 1000, 1);
        Assert.Equal(1000, a.DownBytes);

        meter.Break();
        var gap = meter.Push(5000, 5000, 2000, 1); // 计数继续增长但跨段不计
        Assert.True(gap.Gap);
        Assert.Null(gap.DownRate);
        Assert.Null(gap.UpRate);
        Assert.Equal(1000, gap.DownBytes);
        Assert.Equal(1000, gap.UpBytes);

        var next = meter.Push(5500, 5250, 2500, 1); // 相对 5000/5000：500ms
        Assert.False(next.Gap);
        Assert.Equal(1000d, next.DownRate!.Value, 6); // 500/0.5
        Assert.Equal(500d, next.UpRate!.Value, 6);    // 250/0.5
        Assert.Equal(1500, next.DownBytes);
        Assert.Equal(1250, next.UpBytes);
    }

    [Fact]
    public void Break_OnlyAffectsTheImmediateNextFrame()
    {
        var meter = new TrafficMeter();
        meter.Push(0, 0, 0, 1);

        meter.Break();
        var gap = meter.Push(100, 100, 1000, 1);
        Assert.True(gap.Gap);
        Assert.Null(gap.DownRate);
        Assert.Null(gap.UpRate);
        Assert.Equal(0, gap.DownBytes);
        Assert.Equal(0, gap.UpBytes);

        var ok = meter.Push(200, 300, 2000, 1);
        Assert.False(ok.Gap);
        Assert.Equal(100d, ok.DownRate!.Value, 6);
        Assert.Equal(200d, ok.UpRate!.Value, 6);
        Assert.Equal(100, ok.DownBytes);
        Assert.Equal(200, ok.UpBytes);
    }

    [Fact]
    public void BreakBeforeFirstSample_NextFrameIsGapWithZeroTotals()
    {
        var meter = new TrafficMeter();
        meter.Break();

        var r = meter.Push(100, 200, 0, 1);
        Assert.True(r.Gap);
        Assert.Null(r.DownRate);
        Assert.Null(r.UpRate);
        Assert.Equal(0, r.DownBytes);
        Assert.Equal(0, r.UpBytes);

        var next = meter.Push(300, 400, 1000, 1);
        Assert.False(next.Gap);
        Assert.Equal(200d, next.DownRate!.Value, 6);
        Assert.Equal(200d, next.UpRate!.Value, 6);
        Assert.Equal(200, next.DownBytes);
        Assert.Equal(200, next.UpBytes);
    }

    [Fact]
    public void Reset_ClearsTotalsBaselineAndPendingBreak()
    {
        var meter = new TrafficMeter();
        meter.Push(0, 0, 0, 1);
        meter.Push(1000, 2000, 1000, 1);
        meter.Break();

        meter.Reset();

        var first = meter.Push(50, 60, 5000, 9); // 复位后首帧：不沿用旧基准，也不保留待处理断点
        Assert.Equal(new TrafficReading(null, null, 0, 0, false), first);

        var second = meter.Push(150, 160, 6000, 9);
        Assert.False(second.Gap);
        Assert.Equal(100d, second.DownRate!.Value, 6);
        Assert.Equal(100d, second.UpRate!.Value, 6);
        Assert.Equal(100, second.DownBytes);
        Assert.Equal(100, second.UpBytes);
    }

    [Fact]
    public void NegativeArguments_Throw_AndDoNotPolluteState()
    {
        var meter = new TrafficMeter();
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(-1, 0, 0, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(0, -1, 0, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(0, 0, -1, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(0, 0, 0, -1));

        // 失败调用不建立基线：下一次合法调用仍视为首个样本
        var first = meter.Push(100, 200, 0, 1);
        Assert.Equal(new TrafficReading(null, null, 0, 0, false), first);

        var ok = meter.Push(600, 700, 500, 1);
        Assert.False(ok.Gap);
        Assert.Equal(1000d, ok.DownRate!.Value, 6);
        Assert.Equal(1000d, ok.UpRate!.Value, 6);
        Assert.Equal(500, ok.DownBytes);
        Assert.Equal(500, ok.UpBytes);

        // 失败调用不改变基线、累计与时间
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(-5, 800, 1000, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(700, -5, 1000, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(700, 800, -5, 1));

        var next = meter.Push(1600, 1700, 1500, 1); // 相对 (600,700)@500：1000ms
        Assert.False(next.Gap);
        Assert.Equal(1000d, next.DownRate!.Value, 6);
        Assert.Equal(1000d, next.UpRate!.Value, 6);
        Assert.Equal(1500, next.DownBytes);
        Assert.Equal(1500, next.UpBytes);

        // 失败调用不消耗 Break() 标记
        meter.Break();
        Assert.Throws<ArgumentOutOfRangeException>(() => meter.Push(-1, 0, 2000, 1));
        var gap = meter.Push(1700, 1800, 2000, 1);
        Assert.True(gap.Gap);
        Assert.Null(gap.DownRate);
        Assert.Null(gap.UpRate);
        Assert.Equal(1500, gap.DownBytes);
        Assert.Equal(1500, gap.UpBytes);
    }

    [Fact]
    public void AccumulatedBytes_SaturateAtLongMaxValue_WithoutOverflow()
    {
        var meter = new TrafficMeter();
        meter.Push(0, 0, 0, 1);
        var nearly = meter.Push(long.MaxValue - 5, long.MaxValue - 3, 1000, 1);
        Assert.False(nearly.Gap);
        Assert.Equal(long.MaxValue - 5, nearly.DownBytes);
        Assert.Equal(long.MaxValue - 3, nearly.UpBytes);

        // 换代开启新段：基线从 0 开始，旧段累计保留
        var gap = meter.Push(0, 0, 2000, 2);
        Assert.True(gap.Gap);
        Assert.Equal(long.MaxValue - 5, gap.DownBytes);
        Assert.Equal(long.MaxValue - 3, gap.UpBytes);

        // 新段 +10 字节：累计饱和到 long.MaxValue，不溢出为负；速率仍按本段差值计算
        var sat = meter.Push(10, 10, 3000, 2);
        Assert.False(sat.Gap);
        Assert.Equal(long.MaxValue, sat.DownBytes);
        Assert.Equal(long.MaxValue, sat.UpBytes);
        Assert.Equal(10d, sat.DownRate!.Value, 6);
        Assert.Equal(10d, sat.UpRate!.Value, 6);

        // 饱和后继续累计仍保持 long.MaxValue
        var after = meter.Push(20, 20, 4000, 2);
        Assert.False(after.Gap);
        Assert.Equal(long.MaxValue, after.DownBytes);
        Assert.Equal(long.MaxValue, after.UpBytes);
        Assert.Equal(10d, after.DownRate!.Value, 6);

        // 恰好补足到 long.MaxValue 不提前饱和
        meter.Reset();
        meter.Push(0, 0, 0, 3);
        meter.Push(long.MaxValue - 5, 0, 1000, 3);
        var segGap = meter.Push(0, 0, 2000, 4);
        Assert.True(segGap.Gap);
        Assert.Equal(long.MaxValue - 5, segGap.DownBytes);
        var exact = meter.Push(5, 0, 3000, 4);
        Assert.False(exact.Gap);
        Assert.Equal(long.MaxValue, exact.DownBytes);
        Assert.Equal(5d, exact.DownRate!.Value, 6);
        Assert.Equal(0d, exact.UpRate!.Value, 6);
    }
}
