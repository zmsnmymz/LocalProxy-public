using System.Globalization;
using System.Text;

namespace DshProxy.Runtime;

public enum Stage { Login, Network, Core, Pac, Pool, Uu, Explicit, Environment }

public enum Health { Unknown, Ready, Failed, Paused }

public enum Reason { None, Timeout, Owner, Protocol, Mismatch, Missing, Interrupted }

public sealed record Milestone(Stage Stage, Health Health, long AtMs, Reason Reason, int Recoveries, long? LastReadyMs);

/// <summary>
/// 合成就绪时间线。时间由外部传入（同一登录起非负毫秒），按组件独立记录且不允许时间倒流。
/// 只接收枚举与数值，不保存任何原始文本。
/// </summary>
public sealed class Timeline
{
    private static readonly Stage[] StageOrder = Enum.GetValues<Stage>();

    private readonly object _gate = new();
    private readonly Component[] _components = CreateComponents();

    public void Record(Stage stage, Health health, long atMs, Reason reason = Reason.None)
    {
        if (!Enum.IsDefined(stage)) throw new ArgumentOutOfRangeException(nameof(stage));
        if (!Enum.IsDefined(health)) throw new ArgumentOutOfRangeException(nameof(health));
        if (!Enum.IsDefined(reason)) throw new ArgumentOutOfRangeException(nameof(reason));

        // 时间必须非负；早于该组件已记录时间的乱序事件被忽略，避免时间或状态回退。
        if (atMs < 0) atMs = 0;

        lock (_gate)
        {
            var component = _components[(int)stage];
            if (atMs < component.AtMs) return;
            component.Apply(health, atMs, reason);
        }
    }

    public IReadOnlyList<Milestone> Snapshot()
    {
        lock (_gate)
        {
            var items = new Milestone[StageOrder.Length];
            for (var i = 0; i < StageOrder.Length; i++)
            {
                items[i] = _components[(int)StageOrder[i]].ToMilestone();
            }

            return Array.AsReadOnly(items);
        }
    }

    public string Export()
    {
        var snapshot = Snapshot();
        var text = new StringBuilder();
        text.AppendLine("合成就绪时间线");
        foreach (var item in snapshot)
        {
            text.Append(DiagnosticText.StageName(item.Stage))
                .Append("：")
                .Append(DiagnosticText.HealthName(item.Health))
                .Append("，时间 ")
                .Append(item.AtMs.ToString(CultureInfo.InvariantCulture))
                .Append(" ms，原因 ")
                .Append(DiagnosticText.ReasonName(item.Reason))
                .Append("，恢复 ")
                .Append(item.Recoveries.ToString(CultureInfo.InvariantCulture))
                .Append(" 次，最近就绪 ")
                .Append(item.LastReadyMs.HasValue
                    ? item.LastReadyMs.Value.ToString(CultureInfo.InvariantCulture) + " ms"
                    : "无")
                .AppendLine();
        }

        return text.ToString();
    }

    private static Component[] CreateComponents()
    {
        var components = new Component[StageOrder.Length];
        for (var i = 0; i < StageOrder.Length; i++)
        {
            components[i] = new Component(StageOrder[i]);
        }

        return components;
    }

    private sealed class Component(Stage stage)
    {
        private bool _failedSinceReady;

        public Stage Stage { get; } = stage;
        public Health Health { get; private set; } = Health.Unknown;
        public long AtMs { get; private set; }
        public Reason Reason { get; private set; } = Reason.None;
        public int Recoveries { get; private set; }
        public long? LastReadyMs { get; private set; }

        public void Apply(Health health, long atMs, Reason reason)
        {
            AtMs = atMs;
            switch (health)
            {
                case Health.Failed:
                    _failedSinceReady = true;
                    break;
                case Health.Ready:
                    if (_failedSinceReady)
                    {
                        if (Recoveries < int.MaxValue) Recoveries++;
                        _failedSinceReady = false;
                    }

                    LastReadyMs = atMs;
                    break;
                case Health.Unknown:
                    _failedSinceReady = false;
                    break;
                case Health.Paused:
                    break;
            }

            Health = health;
            Reason = reason;
        }

        public Milestone ToMilestone() => new(Stage, Health, AtMs, Reason, Recoveries, LastReadyMs);
    }
}

/// <summary>
/// 脱敏事件日志。只写入固定中文标签、枚举名称与耗时数值，不接受 URL、查询、地址或任意文本。
/// 单进程内线程安全；写失败不抛出，仅做有上限的失败计数。
/// </summary>
public sealed class SafeLog
{
    private const string LogFileName = "events.log";
    private const string BackupFileName = "events.1.log";
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly object Gate = new();

    private readonly string _directory;
    private readonly string _logPath;
    private readonly string _backupPath;
    private readonly int _maxBytes;
    private int _failures;

    public SafeLog(string directory, int maxBytes = 65536)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        _directory = Path.GetFullPath(directory);
        _logPath = Path.Combine(_directory, LogFileName);
        _backupPath = Path.Combine(_directory, BackupFileName);
        _maxBytes = maxBytes;
    }

    public int Failures => Volatile.Read(ref _failures);

    public void Append(Stage stage, Health health, Reason reason, long elapsedMs)
    {
        if (!Enum.IsDefined(stage)) throw new ArgumentOutOfRangeException(nameof(stage));
        if (!Enum.IsDefined(health)) throw new ArgumentOutOfRangeException(nameof(health));
        if (!Enum.IsDefined(reason)) throw new ArgumentOutOfRangeException(nameof(reason));
        if (elapsedMs < 0) elapsedMs = 0;

        var line = string.Concat(
            "阶段=", DiagnosticText.StageName(stage),
            " 状态=", DiagnosticText.HealthName(health),
            " 原因=", DiagnosticText.ReasonName(reason),
            " 耗时=", elapsedMs.ToString(CultureInfo.InvariantCulture), "ms\n");
        var lineBytes = Utf8NoBom.GetByteCount(line);

        lock (Gate)
        {
            try
            {
                if (lineBytes > _maxBytes)
                {
                    // 单行本身超过容量上限：拒绝写入，不产生超大文件。
                    if (_failures < int.MaxValue) _failures++;
                    return;
                }

                Directory.CreateDirectory(_directory);

                var current = new FileInfo(_logPath);
                if (current.Exists && current.Length > 0 && current.Length + lineBytes > _maxBytes)
                {
                    // 超容量时保留一个备份，覆盖旧的 events.1.log。
                    File.Move(_logPath, _backupPath, overwrite: true);
                }

                File.AppendAllText(_logPath, line, Utf8NoBom);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or NotSupportedException)
            {
                if (_failures < int.MaxValue) _failures++;
            }
        }
    }
}

internal static class DiagnosticText
{
    public static string StageName(Stage stage) => stage switch
    {
        Stage.Login => "登录",
        Stage.Network => "网络",
        Stage.Core => "核心",
        Stage.Pac => "PAC",
        Stage.Pool => "池",
        Stage.Uu => "UU",
        Stage.Explicit => "显式",
        Stage.Environment => "环境",
        _ => "未知",
    };

    public static string HealthName(Health health) => health switch
    {
        Health.Unknown => "未知",
        Health.Ready => "就绪",
        Health.Failed => "失败",
        Health.Paused => "暂停",
        _ => "未知",
    };

    public static string ReasonName(Reason reason) => reason switch
    {
        Reason.None => "无",
        Reason.Timeout => "超时",
        Reason.Owner => "所有者",
        Reason.Protocol => "协议",
        Reason.Mismatch => "不匹配",
        Reason.Missing => "缺失",
        Reason.Interrupted => "中断",
        _ => "无",
    };
}
