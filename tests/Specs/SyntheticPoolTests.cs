using System.Diagnostics;
using DshProxy.PoolLab;
using Xunit;

namespace DshProxy.Specs;

public sealed class SyntheticPoolTests
{
    private const string Auth = "synthetic-auth";
    private static readonly TimeSpan WaitLimit = TimeSpan.FromSeconds(10);

    private static string NewDirectory() =>
        Path.Combine(AppContext.BaseDirectory, "synthetic-pool-" + Guid.NewGuid().ToString("N"));

    private static RefreshRequest Request(
        string id = "a",
        long oldVersion = 0,
        string method = "POST",
        string path = "/refresh",
        string? authorization = Auth,
        int bodySize = 0,
        DateTimeOffset? deadline = null) =>
        new(method, path, authorization, new byte[bodySize], deadline ?? DateTimeOffset.UtcNow.AddMinutes(1), id, oldVersion);

    private static string[] TempFiles(string directory) =>
        Directory.GetFiles(directory).Where(p => p.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)).ToArray();

    [Fact]
    public async Task Authorization_IsStrict_AndRejectedBeforeUpstreamOrStorage()
    {
        Assert.Throws<ArgumentException>(() => new SyntheticPool(NewDirectory(), ""));
        Assert.Throws<ArgumentException>(() => new SyntheticPool(NewDirectory(), "   "));
        Assert.Throws<ArgumentException>(() => new SyntheticPool(NewDirectory(), new string('x', SyntheticPool.MaxAuthorizationLength + 1)));

        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var calls = 0;
        Func<string, long, CancellationToken, Task<long>> upstream = (_, oldVersion, _) =>
        {
            Interlocked.Increment(ref calls);
            return Task.FromResult(oldVersion + 1);
        };

        var results = new[]
        {
            await pool.RefreshAsync(Request(authorization: "wrong"), upstream),
            await pool.RefreshAsync(Request(authorization: ""), upstream),
            await pool.RefreshAsync(Request(authorization: "   "), upstream),
            await pool.RefreshAsync(Request(authorization: null), upstream),
            await pool.RefreshAsync(Request(authorization: new string('x', SyntheticPool.MaxAuthorizationLength + 1)), upstream),
            await pool.RefreshAsync(
                Request(
                    method: "GET",
                    path: "/other",
                    authorization: "wrong",
                    bodySize: SyntheticPool.MaxBodyBytes + 1,
                    deadline: DateTimeOffset.UtcNow.AddMinutes(-1)),
                upstream)
        };

        Assert.All(results, result => Assert.Equal(RefreshStatus.Unauthorized, result.Status));
        Assert.Equal(0, calls);
        Assert.False(Directory.Exists(directory));
        Assert.True(pool.IsReady);
    }

    [Fact]
    public async Task InvalidRequests_AreRejectedBeforeUpstreamOrStorage()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var calls = 0;
        Func<string, long, CancellationToken, Task<long>> upstream = (_, oldVersion, _) =>
        {
            Interlocked.Increment(ref calls);
            return Task.FromResult(oldVersion + 1);
        };

        var get = await pool.RefreshAsync(Request(method: "GET"), upstream);
        var path = await pool.RefreshAsync(Request(path: "/other"), upstream);
        var tooLarge = await pool.RefreshAsync(Request(bodySize: SyntheticPool.MaxBodyBytes + 1), upstream);
        var past = await pool.RefreshAsync(Request(deadline: DateTimeOffset.UtcNow.AddSeconds(-1)), upstream);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var canceled = await pool.RefreshAsync(Request(), upstream, cancellationToken: cts.Token);
        var badId = await pool.RefreshAsync(Request(id: "c"), upstream);
        var negative = await pool.RefreshAsync(Request(oldVersion: -1), upstream);
        var overflow = await pool.RefreshAsync(Request(oldVersion: long.MaxValue), upstream);

        Assert.Equal(RefreshStatus.InvalidRequest, get.Status);
        Assert.Equal(RefreshStatus.InvalidRequest, path.Status);
        Assert.Equal(RefreshStatus.TooLarge, tooLarge.Status);
        Assert.Equal(RefreshStatus.DeadlineExceeded, past.Status);
        Assert.Equal(RefreshStatus.DeadlineExceeded, canceled.Status);
        Assert.Equal(RefreshStatus.InvalidRequest, badId.Status);
        Assert.Equal(RefreshStatus.InvalidRequest, negative.Status);
        Assert.Equal(RefreshStatus.InvalidRequest, overflow.Status);
        Assert.Equal(0, calls);
        Assert.False(Directory.Exists(directory));

        var maxBody = await pool.RefreshAsync(Request(bodySize: SyntheticPool.MaxBodyBytes));
        Assert.Equal(RefreshStatus.Ok, maxBody.Status);
        Assert.Equal(1, maxBody.Version);
    }

    [Fact]
    public async Task LongDeadline_IsCappedToServerLimit_AndAbandonsNonCooperativeUpstream()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var never = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
        var watch = Stopwatch.StartNew();

        var result = await pool.RefreshAsync(
            Request(deadline: DateTimeOffset.UtcNow.AddDays(100)),
            (_, _, _) => never.Task).WaitAsync(WaitLimit);
        watch.Stop();

        Assert.Equal(RefreshStatus.DeadlineExceeded, result.Status);
        Assert.True(watch.Elapsed >= TimeSpan.FromSeconds(4));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(8));
        Assert.False(Directory.Exists(directory));

        var recovered = await pool.RefreshAsync(Request("a", 0)).WaitAsync(WaitLimit);
        Assert.Equal(RefreshStatus.Ok, recovered.Status);
        Assert.Equal(1, recovered.Version);
    }

    [Fact]
    public async Task NonCooperativeUpstream_DoesNotHoldSlotPastDeadline()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var never = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);

        var result = await pool.RefreshAsync(
            Request("a", 0, deadline: DateTimeOffset.UtcNow.AddMilliseconds(150)),
            (_, _, _) => never.Task).WaitAsync(WaitLimit);

        Assert.Equal(RefreshStatus.DeadlineExceeded, result.Status);
        var recovered = await pool.RefreshAsync(Request("a", 0)).WaitAsync(WaitLimit);
        Assert.Equal(RefreshStatus.Ok, recovered.Status);
        Assert.Equal(1, recovered.Version);
    }

    [Fact]
    public async Task Deadline_CancelsCooperativeUpstream()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Func<string, long, CancellationToken, Task<long>> upstream = async (_, _, token) =>
        {
            started.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
            return 1;
        };

        var task = pool.RefreshAsync(Request(deadline: DateTimeOffset.UtcNow.AddMilliseconds(200)), upstream);
        await started.Task.WaitAsync(WaitLimit);
        var result = await task.WaitAsync(WaitLimit);

        Assert.Equal(RefreshStatus.DeadlineExceeded, result.Status);
        Assert.True(pool.IsReady);
        Assert.True(pool.Health());
    }

    [Fact]
    public async Task Stop_RejectsNewRequests_WhileHealthRemainsAvailable()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var calls = 0;
        Assert.True(pool.IsReady);
        Assert.True(pool.Health());

        pool.Stop();
        Assert.False(pool.IsReady);
        Assert.True(pool.Health());

        var result = await pool.RefreshAsync(
            Request(),
            (_, oldVersion, _) =>
            {
                Interlocked.Increment(ref calls);
                return Task.FromResult(oldVersion + 1);
            });
        Assert.Equal(RefreshStatus.Stopped, result.Status);
        Assert.Equal(0, calls);
        Assert.False(Directory.Exists(directory));
    }

    [Fact]
    public async Task ThirdConcurrentRefresh_IsRejectedFast_AndSlotReleasedAfterCompletion()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var enteredA = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var enteredB = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseA = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseB = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        Func<string, long, CancellationToken, Task<long>> Upstream(TaskCompletionSource entered, TaskCompletionSource release) =>
            async (_, oldVersion, token) =>
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(token);
                return oldVersion + 1;
            };

        var first = pool.RefreshAsync(Request("a", 0), Upstream(enteredA, releaseA));
        var second = pool.RefreshAsync(Request("b", 0), Upstream(enteredB, releaseB));
        try
        {
            await enteredA.Task.WaitAsync(WaitLimit);
            await enteredB.Task.WaitAsync(WaitLimit);
            Assert.True(pool.IsReady);

            var busy = await pool.RefreshAsync(Request("a", 0)).WaitAsync(WaitLimit);
            Assert.Equal(RefreshStatus.Busy, busy.Status);

            releaseA.TrySetResult();
            var firstResult = await first.WaitAsync(WaitLimit);
            Assert.Equal(RefreshStatus.Ok, firstResult.Status);
            Assert.Equal(1, firstResult.Version);

            var afterRelease = await pool.RefreshAsync(Request("a", 1)).WaitAsync(WaitLimit);
            Assert.Equal(RefreshStatus.Ok, afterRelease.Status);
            Assert.Equal(2, afterRelease.Version);
        }
        finally
        {
            releaseA.TrySetResult();
            releaseB.TrySetResult();
        }

        var secondResult = await second.WaitAsync(WaitLimit);
        Assert.Equal(RefreshStatus.Ok, secondResult.Status);
        Assert.Equal(1, secondResult.Version);
    }

    [Fact]
    public async Task SameIdConcurrentRefresh_CoalescesToSingleUpstreamCall()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        Func<string, long, CancellationToken, Task<long>> upstream = async (_, oldVersion, token) =>
        {
            Interlocked.Increment(ref calls);
            entered.TrySetResult();
            await release.Task.WaitAsync(token);
            return oldVersion + 1;
        };

        var first = pool.RefreshAsync(Request("a", 0), upstream);
        try
        {
            await entered.Task.WaitAsync(WaitLimit);
            var second = pool.RefreshAsync(Request("a", 0), upstream);
            release.TrySetResult();
            var results = await Task.WhenAll(first, second).WaitAsync(WaitLimit);
            Assert.Equal(1, calls);
            Assert.All(results, result =>
            {
                Assert.Equal(RefreshStatus.Ok, result.Status);
                Assert.Equal(1, result.Version);
            });
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task DifferentIds_RunUpstreamInParallel_AndPersistForNewInstance()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var enteredA = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var enteredB = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseA = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseB = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        Func<string, long, CancellationToken, Task<long>> Upstream(TaskCompletionSource entered, TaskCompletionSource release) =>
            async (_, oldVersion, token) =>
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(token);
                return oldVersion + 1;
            };

        var first = pool.RefreshAsync(Request("a", 0), Upstream(enteredA, releaseA));
        var second = pool.RefreshAsync(Request("b", 0), Upstream(enteredB, releaseB));
        try
        {
            await enteredA.Task.WaitAsync(WaitLimit);
            await enteredB.Task.WaitAsync(WaitLimit);
        }
        finally
        {
            releaseA.TrySetResult();
            releaseB.TrySetResult();
        }

        var results = await Task.WhenAll(first, second).WaitAsync(WaitLimit);
        Assert.Equal(RefreshStatus.Ok, results[0].Status);
        Assert.Equal(1, results[0].Version);
        Assert.Equal(RefreshStatus.Ok, results[1].Status);
        Assert.Equal(1, results[1].Version);

        var restarted = new SyntheticPool(directory, Auth);
        var a = await restarted.RefreshAsync(Request("a", 1));
        var b = await restarted.RefreshAsync(Request("b", 1));
        Assert.Equal(RefreshStatus.Ok, a.Status);
        Assert.Equal(2, a.Version);
        Assert.Equal(RefreshStatus.Ok, b.Status);
        Assert.Equal(2, b.Version);
    }

    [Theory]
    [InlineData("")]
    [InlineData("a=1\nb=2\na=3\n")]
    [InlineData("c=1\n")]
    [InlineData("a=x\n")]
    [InlineData("a=1\n\n")]
    [InlineData("a=1\nb=2=3\n")]
    public async Task CorruptDataFile_IsRejectedAndPreserved(string content)
    {
        var directory = NewDirectory();
        Directory.CreateDirectory(directory);
        var dataPath = Path.Combine(directory, "records.dat");
        await File.WriteAllTextAsync(dataPath, content);
        var pool = new SyntheticPool(directory, Auth);

        var result = await pool.RefreshAsync(Request("a", 0));

        Assert.Equal(RefreshStatus.Failed, result.Status);
        Assert.Equal(content, await File.ReadAllTextAsync(dataPath));
        Assert.Empty(TempFiles(directory));
    }

    [Fact]
    public async Task UpstreamVersion_MustStrictlyIncrease_AndOverflowIsRejected()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);

        var same = await pool.RefreshAsync(Request("a", 0), (_, oldVersion, _) => Task.FromResult(oldVersion));
        var lower = await pool.RefreshAsync(Request("a", 0), (_, _, _) => Task.FromResult(-1L));
        Assert.Equal(RefreshStatus.Failed, same.Status);
        Assert.Equal(RefreshStatus.Failed, lower.Status);
        Assert.False(Directory.Exists(directory));

        var calls = 0;
        var overflow = await pool.RefreshAsync(
            Request("a", long.MaxValue),
            (_, oldVersion, _) =>
            {
                Interlocked.Increment(ref calls);
                return Task.FromResult(oldVersion + 1);
            });
        Assert.Equal(RefreshStatus.InvalidRequest, overflow.Status);
        Assert.Equal(0, calls);

        var absent = await pool.RefreshAsync(Request("a", long.MaxValue - 1));
        Assert.Equal(RefreshStatus.Conflict, absent.Status);
        var seed = await pool.RefreshAsync(Request("a", 0), (_, _, _) => Task.FromResult(long.MaxValue - 1));
        Assert.Equal(RefreshStatus.Ok, seed.Status);
        var max = await pool.RefreshAsync(Request("a", long.MaxValue - 1));
        Assert.Equal(RefreshStatus.Ok, max.Status);
        Assert.Equal(long.MaxValue, max.Version);

        var afterMax = await pool.RefreshAsync(Request("a", long.MaxValue));
        Assert.Equal(RefreshStatus.InvalidRequest, afterMax.Status);
    }

    [Fact]
    public async Task InjectedFaultAfterTempWrite_KeepsOldVersion_AndRestartReadsItBack()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var first = await pool.RefreshAsync(Request("a", 0));
        Assert.Equal(RefreshStatus.Ok, first.Status);
        Assert.Equal(1, first.Version);

        var tempObserved = false;
        Func<string, long, CancellationToken, Task> fault = (_, _, _) =>
        {
            tempObserved = TempFiles(directory).Length == 1;
            return Task.FromException(new IOException("simulated write failure"));
        };
        var failed = await pool.RefreshAsync(
            Request("a", 1),
            upstream: (_, oldVersion, _) => Task.FromResult(oldVersion + 1),
            beforeCommit: fault);
        Assert.Equal(RefreshStatus.Failed, failed.Status);
        Assert.True(tempObserved);
        Assert.Empty(TempFiles(directory));

        var restarted = new SyntheticPool(directory, Auth);
        var stale = await restarted.RefreshAsync(Request("a", 0));
        Assert.Equal(RefreshStatus.Conflict, stale.Status);
        Assert.Equal(1, stale.Version);

        var next = await restarted.RefreshAsync(Request("a", 1));
        Assert.Equal(RefreshStatus.Ok, next.Status);
        Assert.Equal(2, next.Version);
    }

    [Fact]
    public async Task CancellationBeforeMove_PreservesOldVersion_AndRemovesTemp()
    {
        var directory = NewDirectory();
        var pool = new SyntheticPool(directory, Auth);
        var first = await pool.RefreshAsync(Request("a", 0));
        Assert.Equal(RefreshStatus.Ok, first.Status);
        Assert.Equal(1, first.Version);

        using var cts = new CancellationTokenSource();
        Func<string, long, CancellationToken, Task> cancel = (_, _, _) =>
        {
            cts.Cancel();
            return Task.CompletedTask;
        };
        var result = await pool.RefreshAsync(Request("a", 1), beforeCommit: cancel, cancellationToken: cts.Token);
        Assert.Equal(RefreshStatus.DeadlineExceeded, result.Status);
        Assert.Empty(TempFiles(directory));

        var restarted = new SyntheticPool(directory, Auth);
        var stale = await restarted.RefreshAsync(Request("a", 0));
        Assert.Equal(RefreshStatus.Conflict, stale.Status);
        Assert.Equal(1, stale.Version);
    }
}
