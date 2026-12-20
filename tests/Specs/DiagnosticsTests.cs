using System.Text;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class DiagnosticsTests
{
    // ---------- Timeline ----------

    [Fact]
    public void Snapshot_ReturnsAllStagesInOrder_DefaultsToUnknown()
    {
        var timeline = new Timeline();

        var snapshot = timeline.Snapshot();

        Assert.Equal(Enum.GetValues<Stage>(), snapshot.Select(m => m.Stage));
        Assert.All(snapshot, m =>
        {
            Assert.Equal(Health.Unknown, m.Health);
            Assert.Equal(0, m.AtMs);
            Assert.Equal(Reason.None, m.Reason);
            Assert.Equal(0, m.Recoveries);
            Assert.Null(m.LastReadyMs);
        });
    }

    [Fact]
    public void Record_TracksComponentsIndependently_AndIgnoresBackwardsTime()
    {
        var timeline = new Timeline();

        timeline.Record(Stage.Login, Health.Ready, 500);
        timeline.Record(Stage.Network, Health.Ready, 100);
        timeline.Record(Stage.Network, Health.Failed, 50, Reason.Timeout);   // 倒流，忽略
        timeline.Record(Stage.Login, Health.Failed, 400, Reason.Owner);      // 倒流，忽略
        timeline.Record(Stage.Network, Health.Paused, 120);                  // 正常推进

        var snapshot = timeline.Snapshot();
        var login = snapshot.Single(m => m.Stage == Stage.Login);
        var network = snapshot.Single(m => m.Stage == Stage.Network);

        Assert.Equal(Health.Ready, login.Health);
        Assert.Equal(500, login.AtMs);
        Assert.Equal(Reason.None, login.Reason);
        Assert.Equal(500, login.LastReadyMs);

        Assert.Equal(Health.Paused, network.Health);
        Assert.Equal(120, network.AtMs);
        Assert.Equal(0, network.Recoveries);
        Assert.Equal(100, network.LastReadyMs);
    }

    [Fact]
    public void Record_CountsRecoveriesAfterFailure_AndUpdatesLastReady()
    {
        var timeline = new Timeline();

        timeline.Record(Stage.Pool, Health.Ready, 100);
        timeline.Record(Stage.Pool, Health.Paused, 150);
        timeline.Record(Stage.Pool, Health.Ready, 180);          // 未失败，不计数
        timeline.Record(Stage.Pool, Health.Failed, 200, Reason.Timeout);
        timeline.Record(Stage.Pool, Health.Ready, 300, Reason.None);   // 恢复 1
        timeline.Record(Stage.Pool, Health.Failed, 400, Reason.Protocol);
        timeline.Record(Stage.Pool, Health.Ready, 500);          // 恢复 2

        var pool = timeline.Snapshot().Single(m => m.Stage == Stage.Pool);

        Assert.Equal(Health.Ready, pool.Health);
        Assert.Equal(2, pool.Recoveries);
        Assert.Equal(500, pool.LastReadyMs);
        Assert.Equal(Reason.None, pool.Reason);
    }

    [Fact]
    public void Export_IsChineseFriendly_AndContainsOnlyEnumLabels()
    {
        var timeline = new Timeline();
        timeline.Record(Stage.Environment, Health.Failed, 42, Reason.Missing);
        timeline.Record(Stage.Environment, Health.Ready, 84);
        timeline.Record(Stage.Uu, Health.Paused, 10, Reason.Interrupted);

        var text = timeline.Export();
        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal("合成就绪时间线", lines[0].TrimEnd('\r'));
        Assert.Equal(1 + Enum.GetValues<Stage>().Length, lines.Length);
        Assert.Contains("环境：就绪，时间 84 ms，原因 无，恢复 1 次，最近就绪 84 ms", text);
        Assert.Contains("UU：暂停，时间 10 ms，原因 中断，恢复 0 次，最近就绪 无", text);
        Assert.Contains("登录：未知，时间 0 ms，原因 无，恢复 0 次，最近就绪 无", text);
        Assert.DoesNotContain("http", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("://", text);
    }

    // ---------- SafeLog ----------

    [Fact]
    public void Append_WritesFixedFile_WithChineseLabelsOnly()
    {
        using var temp = new TempDirectory();
        var log = new SafeLog(temp.Path);

        log.Append(Stage.Network, Health.Ready, Reason.None, 120);

        Assert.Equal(0, log.Failures);
        var content = File.ReadAllText(Path.Combine(temp.Path, "events.log"), Encoding.UTF8);
        Assert.Equal("阶段=网络 状态=就绪 原因=无 耗时=120ms\n", content.Replace("\r\n", "\n"));
        Assert.False(File.Exists(Path.Combine(temp.Path, "events.1.log")));
    }

    [Fact]
    public void Append_RotatesWhenExceedingMaxBytes_AndKeepsSingleBackup()
    {
        using var temp = new TempDirectory();
        var log = new SafeLog(temp.Path, maxBytes: 60);

        log.Append(Stage.Login, Health.Ready, Reason.None, 1);
        log.Append(Stage.Core, Health.Failed, Reason.Timeout, 2);
        log.Append(Stage.Pac, Health.Ready, Reason.Mismatch, 3);

        Assert.Equal(0, log.Failures);
        var current = File.ReadAllText(Path.Combine(temp.Path, "events.log"), Encoding.UTF8);
        var backup = File.ReadAllText(Path.Combine(temp.Path, "events.1.log"), Encoding.UTF8);

        Assert.Contains("阶段=PAC", current);
        Assert.DoesNotContain("阶段=核心", current);
        Assert.Contains("阶段=核心", backup);
        Assert.DoesNotContain("阶段=登录", backup);

        var files = Directory.GetFiles(temp.Path).Select(Path.GetFileName).OrderBy(n => n).ToArray();
        Assert.Equal(new[] { "events.1.log", "events.log" }, files);
    }

    [Fact]
    public void Append_WriteFailure_IsBoundedCountedAndDoesNotThrow()
    {
        using var temp = new TempDirectory();
        var blockedPath = Path.Combine(temp.Path, "blocked");
        File.WriteAllText(blockedPath, "occupied");

        var log = new SafeLog(blockedPath);

        log.Append(Stage.Network, Health.Failed, Reason.Timeout, 10);
        log.Append(Stage.Network, Health.Failed, Reason.Timeout, 20);
        log.Append(Stage.Network, Health.Ready, Reason.None, 30);

        Assert.Equal(3, log.Failures);
        Assert.True(File.Exists(blockedPath));   // 原文件未被破坏
    }

    [Fact]
    public void Append_LineLargerThanMaxBytes_IsRejectedAndCounted()
    {
        using var temp = new TempDirectory();
        var log = new SafeLog(temp.Path, maxBytes: 1);

        log.Append(Stage.Network, Health.Ready, Reason.None, 120);

        Assert.Equal(1, log.Failures);
        Assert.False(File.Exists(Path.Combine(temp.Path, "events.log")));
        Assert.False(File.Exists(Path.Combine(temp.Path, "events.1.log")));
        Assert.Empty(Directory.GetFiles(temp.Path));
    }

    [Fact]
    public void Append_TwoInstancesSameDirectory_AreThreadSafe()
    {
        using var temp = new TempDirectory();
        var first = new SafeLog(temp.Path, maxBytes: 1024 * 1024);
        var second = new SafeLog(temp.Path, maxBytes: 1024 * 1024);
        const int writersPerInstance = 32;

        Parallel.For(0, writersPerInstance * 2, i =>
            (i % 2 == 0 ? first : second).Append(Stage.Pool, Health.Ready, Reason.None, i));

        Assert.Equal(0, first.Failures);
        Assert.Equal(0, second.Failures);
        var lines = File.ReadAllLines(Path.Combine(temp.Path, "events.log"));
        Assert.Equal(writersPerInstance * 2, lines.Length);
        Assert.All(lines, line => Assert.StartsWith("阶段=池 状态=就绪 原因=无 耗时=", line));
    }

    [Fact]
    public void Append_IsThreadSafe_UnderParallelWriters()
    {
        using var temp = new TempDirectory();
        var log = new SafeLog(temp.Path, maxBytes: 1024 * 1024);
        const int writers = 64;

        Parallel.For(0, writers, i =>
            log.Append(Stage.Pool, Health.Ready, Reason.None, i));

        Assert.Equal(0, log.Failures);
        var lines = File.ReadAllLines(Path.Combine(temp.Path, "events.log"));
        Assert.Equal(writers, lines.Length);
        Assert.All(lines, line => Assert.StartsWith("阶段=池 状态=就绪 原因=无 耗时=", line));
    }

    [Fact]
    public void Constructor_RejectsInvalidArguments()
    {
        Assert.Throws<ArgumentException>(() => new SafeLog(" "));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SafeLog("x", 0));
    }

    private sealed class TempDirectory : IDisposable
    {
        public TempDirectory()
        {
            Path = System.IO.Path.Combine(
                AppContext.BaseDirectory,
                "diagnostics-tests-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose()
        {
            // 仅清理本次测试在 AppContext.BaseDirectory 下自建的独享目录。
            var full = System.IO.Path.GetFullPath(Path);
            var baseDir = System.IO.Path.GetFullPath(AppContext.BaseDirectory);
            if (full.StartsWith(baseDir, StringComparison.OrdinalIgnoreCase) && Directory.Exists(full))
            {
                Directory.Delete(full, recursive: true);
            }
        }
    }
}
