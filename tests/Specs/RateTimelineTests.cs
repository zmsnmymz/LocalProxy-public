using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class RateTimelineTests
{
    private static TrafficReading Reading(double? down, double? up, bool gap = false)
        => new(down, up, 0, 0, gap);

    // ---------- 构造与快照 ----------

    [Fact]
    public void NewTimeline_HasNoPoints()
    {
        var timeline = new RateTimeline();

        Assert.Empty(timeline.Points);
    }

    [Fact]
    public void Push_ValidReading_StoresTimestampAndBothRates()
    {
        var timeline = new RateTimeline();

        timeline.Push(1234, Reading(1500.5, 250.25));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(1234, point.StampMs);
        Assert.Equal(1500.5, point.Down!.Value);
        Assert.Equal(250.25, point.Up!.Value);
    }

    [Fact]
    public void Push_ValidZeroRates_ArePreservedAsZeroNotNull()
    {
        var timeline = new RateTimeline();

        timeline.Push(0, Reading(0.0, 0.0));

        var point = Assert.Single(timeline.Points);
        Assert.True(point.Down.HasValue);
        Assert.True(point.Up.HasValue);
        Assert.Equal(0.0, point.Down!.Value);
        Assert.Equal(0.0, point.Up!.Value);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(1.5)]
    [InlineData(double.Epsilon)]
    [InlineData(double.MaxValue)]
    public void Push_ValidBoundaryRates_ArePreserved(double valid)
    {
        var timeline = new RateTimeline();

        timeline.Push(10, Reading(valid, valid));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(valid, point.Down!.Value);
        Assert.Equal(valid, point.Up!.Value);
    }

    [Fact]
    public void Push_NullRates_AreKeptAsNullWithoutGapForcing()
    {
        var timeline = new RateTimeline();

        timeline.Push(0, Reading(null, null));

        var point = Assert.Single(timeline.Points);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_OneNullRate_KeepsTheOther()
    {
        var timeline = new RateTimeline();

        timeline.Push(0, Reading(12.5, null));
        timeline.Push(100, Reading(null, 7.5));

        var points = timeline.Points;
        Assert.Equal(2, points.Count);
        Assert.Equal(12.5, points[0].Down!.Value);
        Assert.Null(points[0].Up);
        Assert.Null(points[1].Down);
        Assert.Equal(7.5, points[1].Up!.Value);
    }

    [Fact]
    public void Points_ReturnsSnapshotUnaffectedByLaterPushOrReset()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));
        timeline.Push(100, Reading(3.0, 4.0));

        var snapshot = timeline.Points;

        timeline.Push(200, Reading(5.0, 6.0));
        Assert.Equal(2, snapshot.Count);
        Assert.Equal(100, snapshot[1].StampMs);
        Assert.Equal(3.0, snapshot[1].Down!.Value);

        timeline.Reset();
        Assert.Equal(2, snapshot.Count);
        Assert.Equal(3.0, snapshot[1].Down!.Value);
        Assert.Empty(timeline.Points);
    }

    [Fact]
    public void Points_SnapshotCannotBeMutated()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));

        var list = Assert.IsAssignableFrom<IList<RatePoint>>(timeline.Points);

        Assert.Throws<NotSupportedException>(() => list[0] = new RatePoint(1, 1, 1));
        Assert.Throws<NotSupportedException>(() => list.Clear());
        Assert.Throws<NotSupportedException>(() => list.Add(new RatePoint(2, 2, 2)));
    }

    // ---------- 单项无效归一为空 ----------

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    [InlineData(-double.Epsilon)]
    [InlineData(-1.0)]
    [InlineData(-double.MaxValue)]
    public void Push_InvalidDownRate_BecomesNull_UpPreserved(double invalid)
    {
        var timeline = new RateTimeline();

        timeline.Push(500, Reading(invalid, 42.5));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(500, point.StampMs);
        Assert.Null(point.Down);
        Assert.Equal(42.5, point.Up!.Value);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    [InlineData(-double.Epsilon)]
    [InlineData(-1.0)]
    [InlineData(-double.MaxValue)]
    public void Push_InvalidUpRate_BecomesNull_DownPreserved(double invalid)
    {
        var timeline = new RateTimeline();

        timeline.Push(500, Reading(42.5, invalid));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(500, point.StampMs);
        Assert.Equal(42.5, point.Down!.Value);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_BothRatesInvalid_BothNull()
    {
        var timeline = new RateTimeline();

        timeline.Push(500, Reading(double.NaN, double.PositiveInfinity));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(500, point.StampMs);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_InvalidRatePoint_StillAdvancesIntervalBaseline()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 1.0));

        timeline.Push(100, Reading(double.NaN, 2.0)); // 单项无效，但时间戳仍推进基准
        timeline.Push(200, Reading(3.0, 4.0));        // 相对 100：100ms 正常

        var points = timeline.Points;
        Assert.Equal(3, points.Count);
        Assert.Null(points[1].Down);
        Assert.Equal(2.0, points[1].Up!.Value);
        Assert.Equal(3.0, points[2].Down!.Value);
        Assert.Equal(4.0, points[2].Up!.Value);
    }

    // ---------- Gap 与 30000ms 间隔 ----------

    [Fact]
    public void Push_GapForcesBothNull_EvenWithValidRates()
    {
        var timeline = new RateTimeline();

        timeline.Push(100, Reading(10.0, 20.0, gap: true));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(100, point.StampMs);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_FirstReadingWithGap_IsDualNullPoint()
    {
        var timeline = new RateTimeline();

        timeline.Push(0, Reading(10.0, 20.0, gap: true));
        timeline.Push(1000, Reading(30.0, 40.0));

        var points = timeline.Points;
        Assert.Equal(2, points.Count);
        Assert.Null(points[0].Down);
        Assert.Null(points[0].Up);
        Assert.Equal(30.0, points[1].Down!.Value);
        Assert.Equal(40.0, points[1].Up!.Value);
    }

    [Fact]
    public void Push_IntervalExactly30000Ms_IsNormal()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));

        timeline.Push(30000, Reading(3.0, 4.0));

        var point = timeline.Points[1];
        Assert.Equal(30000, point.StampMs);
        Assert.Equal(3.0, point.Down!.Value);
        Assert.Equal(4.0, point.Up!.Value);
    }

    [Fact]
    public void Push_Interval30001Ms_IsDualNullBreak()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));

        timeline.Push(30001, Reading(3.0, 4.0));

        var point = timeline.Points[1];
        Assert.Equal(30001, point.StampMs);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_AfterGapPoint_UsesGapPointAsNewBaseline()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));

        timeline.Push(30001, Reading(3.0, 4.0)); // 超时，双空断点
        timeline.Push(31001, Reading(5.0, 6.0)); // 相对 30001：1000ms 正常

        var points = timeline.Points;
        Assert.Equal(3, points.Count);
        Assert.Null(points[1].Down);
        Assert.Null(points[1].Up);
        Assert.Equal(5.0, points[2].Down!.Value);
        Assert.Equal(6.0, points[2].Up!.Value);
    }

    [Fact]
    public void Push_GapPointBaseline_StillHonors30000MsBoundary()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));
        timeline.Push(100, Reading(3.0, 4.0, gap: true));

        timeline.Push(30100, Reading(5.0, 6.0)); // 相对 gap 点恰好 30000ms，正常
        timeline.Push(60101, Reading(7.0, 8.0)); // 相对上一点 30001ms，断点

        var points = timeline.Points;
        Assert.Equal(5.0, points[2].Down!.Value);
        Assert.Equal(6.0, points[2].Up!.Value);
        Assert.Null(points[3].Down);
        Assert.Null(points[3].Up);
    }

    [Fact]
    public void Push_FirstPointAtLongMaxValue_HasNoIntervalBreak()
    {
        var timeline = new RateTimeline();

        timeline.Push(long.MaxValue, Reading(1.0, 2.0));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(long.MaxValue, point.StampMs);
        Assert.Equal(1.0, point.Down!.Value);
        Assert.Equal(2.0, point.Up!.Value);
    }

    [Fact]
    public void Push_HugeTimestampSpan_DoesNotOverflow_AndBecomesBreak()
    {
        var timeline = new RateTimeline();
        timeline.Push(long.MinValue, Reading(1.0, 2.0));

        timeline.Push(long.MaxValue, Reading(3.0, 4.0));

        var points = timeline.Points;
        Assert.Equal(2, points.Count);
        Assert.Equal(long.MaxValue, points[1].StampMs);
        Assert.Null(points[1].Down);
        Assert.Null(points[1].Up);
    }

    [Fact]
    public void Push_LargeTimestamps_Exactly30000MsIsNormal()
    {
        var timeline = new RateTimeline();
        timeline.Push(long.MaxValue - 30000, Reading(1.0, 2.0));

        timeline.Push(long.MaxValue, Reading(3.0, 4.0));

        var point = timeline.Points[1];
        Assert.Equal(3.0, point.Down!.Value);
        Assert.Equal(4.0, point.Up!.Value);
    }

    // ---------- 非递增时间戳 ----------

    [Fact]
    public void Push_EqualTimestamp_ClearsAllPreviousPoints_AndAddsDualNull()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));
        timeline.Push(100, Reading(3.0, 4.0));

        timeline.Push(100, Reading(5.0, 6.0)); // 时间相等，即使速率有效也清空

        var point = Assert.Single(timeline.Points);
        Assert.Equal(100, point.StampMs);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_BackwardsTimestamp_ClearsAllPreviousPoints_AndAddsDualNull()
    {
        var timeline = new RateTimeline();
        timeline.Push(1000, Reading(1.0, 2.0));
        timeline.Push(2000, Reading(3.0, 4.0));

        timeline.Push(1500, Reading(5.0, 6.0)); // 时间倒流，清空并记录当前断点

        var point = Assert.Single(timeline.Points);
        Assert.Equal(1500, point.StampMs);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_NonIncreasingWithGap_AlsoClearsAndAddsSingleDualNull()
    {
        var timeline = new RateTimeline();
        timeline.Push(100, Reading(1.0, 2.0));

        timeline.Push(50, Reading(3.0, 4.0, gap: true));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(50, point.StampMs);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    [Fact]
    public void Push_NonIncreasing_ResetsBaselineToCurrentTimestamp()
    {
        var timeline = new RateTimeline();
        timeline.Push(1000, Reading(1.0, 2.0));
        timeline.Push(2000, Reading(3.0, 4.0));

        timeline.Push(1500, Reading(5.0, 6.0)); // 清空，基准变为 1500
        timeline.Push(1600, Reading(7.0, 8.0)); // 相对 1500：100ms 正常

        var points = timeline.Points;
        Assert.Equal(2, points.Count);
        Assert.Equal(1500, points[0].StampMs);
        Assert.Null(points[0].Down);
        Assert.Equal(1600, points[1].StampMs);
        Assert.Equal(7.0, points[1].Down!.Value);
        Assert.Equal(8.0, points[1].Up!.Value);
    }

    [Fact]
    public void Push_NonIncreasing_ThenExactly30000MsFromNewBaseline_IsNormal()
    {
        var timeline = new RateTimeline();
        timeline.Push(5000, Reading(1.0, 2.0));

        timeline.Push(1000, Reading(3.0, 4.0)); // 清空，基准 1000
        timeline.Push(31000, Reading(5.0, 6.0)); // 相对 1000 恰好 30000ms

        var points = timeline.Points;
        Assert.Equal(2, points.Count);
        Assert.Equal(5.0, points[1].Down!.Value);
        Assert.Equal(6.0, points[1].Up!.Value);
    }

    [Fact]
    public void Push_RepeatedNonIncreasingTimestamps_KeepOnlyCurrentDualNull()
    {
        var timeline = new RateTimeline();
        timeline.Push(500, Reading(1.0, 2.0));

        timeline.Push(400, Reading(3.0, 4.0));
        timeline.Push(400, Reading(5.0, 6.0));
        timeline.Push(300, Reading(7.0, 8.0));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(300, point.StampMs);
        Assert.Null(point.Down);
        Assert.Null(point.Up);
    }

    // ---------- 60 点上限 ----------

    [Fact]
    public void Push_SixtyPoints_AllRetained()
    {
        var timeline = new RateTimeline();
        for (long i = 0; i < 60; i++)
        {
            timeline.Push(i * 1000, Reading(i + 1.0, i + 2.0));
        }

        var points = timeline.Points;
        Assert.Equal(60, points.Count);
        Assert.Equal(0, points[0].StampMs);
        Assert.Equal(1.0, points[0].Down!.Value);
        Assert.Equal(59000, points[59].StampMs);
        Assert.Equal(60.0, points[59].Down!.Value);
        Assert.Equal(61.0, points[59].Up!.Value);
    }

    [Fact]
    public void Push_SixtyFirstPoint_DropsOldestPoint()
    {
        var timeline = new RateTimeline();
        for (long i = 0; i < 60; i++)
        {
            timeline.Push(i * 1000, Reading(i + 1.0, i + 2.0));
        }

        timeline.Push(60000, Reading(61.0, 62.0));

        var points = timeline.Points;
        Assert.Equal(60, points.Count);
        Assert.Equal(1000, points[0].StampMs);
        Assert.Equal(2.0, points[0].Down!.Value);
        Assert.Equal(3.0, points[0].Up!.Value);
        Assert.Equal(60000, points[59].StampMs);
        Assert.Equal(61.0, points[59].Down!.Value);
        Assert.Equal(62.0, points[59].Up!.Value);
    }

    [Fact]
    public void Push_BreakPointsCountTowardSixtyPointLimit()
    {
        var timeline = new RateTimeline();
        for (long i = 0; i < 70; i++)
        {
            timeline.Push(i * 1000, Reading(i + 1.0, i + 2.0, gap: i % 5 == 0));
        }

        var points = timeline.Points;
        Assert.Equal(60, points.Count);
        Assert.Equal(10000, points[0].StampMs); // i=10 为断点且是最旧保留点
        Assert.Null(points[0].Down);
        Assert.Null(points[0].Up);
        Assert.Equal(11000, points[1].StampMs); // i=11 正常
        Assert.Equal(12.0, points[1].Down!.Value);
        Assert.Equal(13.0, points[1].Up!.Value);
        Assert.Equal(69000, points[59].StampMs);
        Assert.Equal(70.0, points[59].Down!.Value);
        Assert.Equal(71.0, points[59].Up!.Value);
    }

    // ---------- Reset ----------

    [Fact]
    public void Reset_ClearsAllPoints()
    {
        var timeline = new RateTimeline();
        timeline.Push(0, Reading(1.0, 2.0));
        timeline.Push(100, Reading(3.0, 4.0));

        timeline.Reset();

        Assert.Empty(timeline.Points);
    }

    [Fact]
    public void Reset_OnEmpty_IsSafe()
    {
        var timeline = new RateTimeline();

        timeline.Reset();
        timeline.Reset();
        timeline.Push(10, Reading(1.0, 2.0));

        var point = Assert.Single(timeline.Points);
        Assert.Equal(1.0, point.Down!.Value);
        Assert.Equal(2.0, point.Up!.Value);
    }

    [Fact]
    public void Reset_ClearsTimestampBaseline_SoEarlierAndMuchLaterStampsAreNormalFirstPoints()
    {
        var timeline = new RateTimeline();
        timeline.Push(5000, Reading(1.0, 2.0));

        timeline.Reset();
        timeline.Push(100, Reading(3.0, 4.0)); // 复位后首点，不按非递增清空
        timeline.Push(200, Reading(5.0, 6.0));

        var points = timeline.Points;
        Assert.Equal(2, points.Count);
        Assert.Equal(100, points[0].StampMs);
        Assert.Equal(3.0, points[0].Down!.Value);
        Assert.Equal(4.0, points[0].Up!.Value);
        Assert.Equal(5.0, points[1].Down!.Value);
        Assert.Equal(6.0, points[1].Up!.Value);

        timeline.Reset();
        timeline.Push(100000, Reading(7.0, 8.0)); // 复位后首点不按 30000ms 间隔断段

        var afterFarReset = Assert.Single(timeline.Points);
        Assert.Equal(100000, afterFarReset.StampMs);
        Assert.Equal(7.0, afterFarReset.Down!.Value);
        Assert.Equal(8.0, afterFarReset.Up!.Value);
    }

    // ---------- 参数校验 ----------

    [Fact]
    public void Push_NullReading_Throws_AndDoesNotPolluteState()
    {
        var timeline = new RateTimeline();
        timeline.Push(100, Reading(1.0, 2.0));

        Assert.Throws<ArgumentNullException>(() => timeline.Push(200, null!));

        timeline.Push(300, Reading(3.0, 4.0));

        var points = timeline.Points;
        Assert.Equal(2, points.Count);
        Assert.Equal(100, points[0].StampMs);
        Assert.Equal(300, points[1].StampMs);
        Assert.Equal(3.0, points[1].Down!.Value); // 相对 100：200ms 正常，证明失败调用未推进基准
        Assert.Equal(4.0, points[1].Up!.Value);
    }

    // ---------- Position ----------

    [Theory]
    [InlineData(100L, 100L, 200L, 0.0)]
    [InlineData(125L, 100L, 200L, 0.25)]
    [InlineData(150L, 100L, 200L, 0.5)]
    [InlineData(175L, 100L, 200L, 0.75)]
    [InlineData(200L, 100L, 200L, 1.0)]
    [InlineData(99L, 100L, 200L, 0.0)]
    [InlineData(0L, 100L, 200L, 0.0)]
    [InlineData(201L, 100L, 200L, 1.0)]
    [InlineData(100000L, 100L, 200L, 1.0)]
    public void Position_InterpolatesLinearly_AndClampsOutOfRange(
        long stampMs, long firstMs, long lastMs, double expected)
    {
        Assert.Equal(expected, RateTimeline.Position(stampMs, firstMs, lastMs), 12);
    }

    [Fact]
    public void Position_FractionalRatio_IsLinear()
    {
        Assert.Equal(1.0 / 3.0, RateTimeline.Position(1, 0, 3), 12);
        Assert.Equal(2.0 / 3.0, RateTimeline.Position(2, 0, 3), 12);
        Assert.Equal(0.333, RateTimeline.Position(333, 0, 1000), 12);
        Assert.Equal(0.001, RateTimeline.Position(1, 0, 1000), 12);
    }

    [Fact]
    public void Position_NegativeTimestamps_AreLinear()
    {
        Assert.Equal(0.0, RateTimeline.Position(-100, -100, 100), 12);
        Assert.Equal(0.5, RateTimeline.Position(0, -100, 100), 12);
        Assert.Equal(0.75, RateTimeline.Position(50, -100, 100), 12);
        Assert.Equal(1.0, RateTimeline.Position(100, -100, 100), 12);
        Assert.Equal(0.0, RateTimeline.Position(-101, -100, 100), 12);
        Assert.Equal(1.0, RateTimeline.Position(101, -100, 100), 12);
    }

    [Fact]
    public void Position_DegenerateInterval_ReturnsOne()
    {
        Assert.Equal(1.0, RateTimeline.Position(500, 500, 500));
        Assert.Equal(1.0, RateTimeline.Position(0, 500, 500));
        Assert.Equal(1.0, RateTimeline.Position(1000, 500, 500));
    }

    [Fact]
    public void Position_InvertedInterval_ReturnsOne()
    {
        Assert.Equal(1.0, RateTimeline.Position(150, 200, 100));
        Assert.Equal(1.0, RateTimeline.Position(200, 200, 100));
        Assert.Equal(1.0, RateTimeline.Position(100, 200, 100));
        Assert.Equal(1.0, RateTimeline.Position(0, 200, 100));
    }

    [Fact]
    public void Position_ExtremeLongValues_DoNotOverflow()
    {
        Assert.Equal(0.0, RateTimeline.Position(long.MinValue, long.MinValue, long.MaxValue));
        Assert.Equal(1.0, RateTimeline.Position(long.MaxValue, long.MinValue, long.MaxValue));
        Assert.Equal(0.5, RateTimeline.Position(0, long.MinValue, long.MaxValue), 12);
        Assert.Equal(0.5, RateTimeline.Position(long.MaxValue / 2, 0, long.MaxValue), 12);
    }

    [Fact]
    public void Position_SinglePointTimeline_IsOne()
    {
        var timeline = new RateTimeline();
        timeline.Push(1234, Reading(1.0, 2.0));

        var points = timeline.Points;
        Assert.Equal(1.0, RateTimeline.Position(points[0].StampMs, points[0].StampMs, points[0].StampMs));
    }
}
