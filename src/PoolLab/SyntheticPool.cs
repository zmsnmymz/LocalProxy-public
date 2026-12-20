using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace DshProxy.PoolLab;

public enum RefreshStatus
{
    Ok,
    Unauthorized,
    InvalidRequest,
    TooLarge,
    DeadlineExceeded,
    Busy,
    Conflict,
    Failed,
    Stopped
}

public sealed record RefreshRequest(
    string Method,
    string Path,
    string? Authorization,
    ReadOnlyMemory<byte> Body,
    DateTimeOffset Deadline,
    string Id,
    long OldVersion);

public sealed record RefreshResult(RefreshStatus Status, long Version);

public sealed class SyntheticPool(string directory, string authorization)
{
    public const int MaxConcurrent = 2;
    public const int MaxBodyBytes = 64 * 1024;
    public const int MaxAuthorizationLength = 256;
    public const int MaxLockAttempts = 50;

    private static readonly TimeSpan ServerTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan LockRetryDelay = TimeSpan.FromMilliseconds(10);

    private readonly string _directory = string.IsNullOrWhiteSpace(directory)
        ? throw new ArgumentException("Directory is required.", nameof(directory))
        : directory;
    private readonly byte[] _authorizationHash = HashAuthorization(authorization);
    private readonly SemaphoreSlim _slots = new(MaxConcurrent, MaxConcurrent);
    private readonly object _inflightGate = new();
    private readonly Dictionary<string, InflightEntry> _inflight = new(StringComparer.Ordinal);
    private volatile bool _stopped;

    public bool IsReady => !_stopped;

    public bool Health() => true;

    public void Stop() => _stopped = true;

    private sealed record InflightEntry(long OldVersion, Task<RefreshResult> Task);

    public async Task<RefreshResult> RefreshAsync(
        RefreshRequest request,
        Func<string, long, CancellationToken, Task<long>>? upstream = null,
        Func<string, long, CancellationToken, Task>? beforeCommit = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!IsAuthorized(request.Authorization))
            return new RefreshResult(RefreshStatus.Unauthorized, 0);
        if (_stopped)
            return new RefreshResult(RefreshStatus.Stopped, 0);
        if (!string.Equals(request.Method, "POST", StringComparison.Ordinal))
            return new RefreshResult(RefreshStatus.InvalidRequest, 0);
        if (!string.Equals(request.Path, "/refresh", StringComparison.Ordinal))
            return new RefreshResult(RefreshStatus.InvalidRequest, 0);
        if (request.Body.Length > MaxBodyBytes)
            return new RefreshResult(RefreshStatus.TooLarge, 0);
        if (request.Id is not ("a" or "b") || request.OldVersion < 0 || request.OldVersion == long.MaxValue)
            return new RefreshResult(RefreshStatus.InvalidRequest, 0);

        var remaining = request.Deadline - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero || cancellationToken.IsCancellationRequested)
            return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);

        if (!_slots.Wait(0))
            return new RefreshResult(RefreshStatus.Busy, 0);

        var transferred = false;
        try
        {
            TaskCompletionSource<RefreshResult>? ownTcs = null;
            InflightEntry? existing = null;
            lock (_inflightGate)
            {
                if (!_inflight.TryGetValue(request.Id, out existing))
                {
                    ownTcs = new TaskCompletionSource<RefreshResult>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _inflight[request.Id] = new InflightEntry(request.OldVersion, ownTcs.Task);
                    transferred = true;
                }
            }

            if (existing is not null)
            {
                using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                waitCts.CancelAfter(CapTimeout(remaining));
                var joined = await AwaitAsync(existing.Task, waitCts.Token).ConfigureAwait(false);
                if (joined.Status == RefreshStatus.Ok && existing.OldVersion != request.OldVersion)
                    return new RefreshResult(RefreshStatus.Conflict, joined.Version);
                return joined;
            }

            // The owner must observe commit or cleanup before returning, even on cancellation.
            await ExecuteAsync(ownTcs!, request, upstream, beforeCommit, cancellationToken, request.Deadline).ConfigureAwait(false);
            return await ownTcs!.Task.ConfigureAwait(false);
        }
        finally
        {
            if (!transferred)
                _slots.Release();
        }
    }

    private static TimeSpan CapTimeout(TimeSpan remaining) =>
        remaining < ServerTimeout ? remaining : ServerTimeout;

    private static byte[] HashAuthorization(string authorization)
    {
        if (string.IsNullOrWhiteSpace(authorization) || authorization.Length > MaxAuthorizationLength)
            throw new ArgumentException("Authorization is invalid.", nameof(authorization));
        return SHA256.HashData(Encoding.UTF8.GetBytes(authorization));
    }

    private static async Task<RefreshResult> AwaitAsync(Task<RefreshResult> task, CancellationToken token)
    {
        try
        {
            return await task.WaitAsync(token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);
        }
    }

    private bool IsAuthorized(string? presented)
    {
        if (string.IsNullOrWhiteSpace(presented) || presented.Length > MaxAuthorizationLength)
            return false;
        var presentedHash = SHA256.HashData(Encoding.UTF8.GetBytes(presented));
        return CryptographicOperations.FixedTimeEquals(_authorizationHash, presentedHash);
    }

    private async Task ExecuteAsync(
        TaskCompletionSource<RefreshResult> tcs,
        RefreshRequest request,
        Func<string, long, CancellationToken, Task<long>>? upstream,
        Func<string, long, CancellationToken, Task>? beforeCommit,
        CancellationToken cancellationToken,
        DateTimeOffset deadline)
    {
        RefreshResult result;
        try
        {
            using var opCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var remaining = deadline - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                result = new RefreshResult(RefreshStatus.DeadlineExceeded, 0);
            }
            else
            {
                opCts.CancelAfter(CapTimeout(remaining));
                result = await RunCoreAsync(request, upstream, beforeCommit, opCts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            result = new RefreshResult(RefreshStatus.DeadlineExceeded, 0);
        }
        catch
        {
            result = new RefreshResult(RefreshStatus.Failed, 0);
        }
        finally
        {
            lock (_inflightGate)
                _inflight.Remove(request.Id);
            _slots.Release();
        }

        tcs.TrySetResult(result);
    }

    private async Task<RefreshResult> RunCoreAsync(
        RefreshRequest request,
        Func<string, long, CancellationToken, Task<long>>? upstream,
        Func<string, long, CancellationToken, Task>? beforeCommit,
        CancellationToken token)
    {
        long newVersion;
        try
        {
            if (token.IsCancellationRequested)
                return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);
            if (upstream is null)
            {
                newVersion = request.OldVersion + 1;
            }
            else
            {
                newVersion = await upstream(request.Id, request.OldVersion, token).WaitAsync(token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);
        }
        catch
        {
            return new RefreshResult(RefreshStatus.Failed, 0);
        }

        if (newVersion <= request.OldVersion)
            return new RefreshResult(RefreshStatus.Failed, 0);
        if (token.IsCancellationRequested)
            return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);

        return await CommitAsync(request.Id, request.OldVersion, newVersion, beforeCommit, token).ConfigureAwait(false);
    }

    private async Task<RefreshResult> CommitAsync(
        string id,
        long oldVersion,
        long newVersion,
        Func<string, long, CancellationToken, Task>? beforeCommit,
        CancellationToken token)
    {
        string? temp = null;
        try
        {
            Directory.CreateDirectory(_directory);
            var dataPath = Path.Combine(_directory, "records.dat");
            var lockPath = Path.Combine(_directory, "records.lock");
            using var lockStream = await AcquireLockAsync(lockPath, token).ConfigureAwait(false);

            var records = await ReadAsync(dataPath, token).ConfigureAwait(false);
            var currentVersion = records.TryGetValue(id, out var version) ? version : 0;
            if (currentVersion != oldVersion)
                return new RefreshResult(RefreshStatus.Conflict, currentVersion);
            if (newVersion <= oldVersion)
                return new RefreshResult(RefreshStatus.Failed, 0);
            if (token.IsCancellationRequested)
                return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);

            records[id] = newVersion;
            temp = Path.Combine(_directory, $".records-{Guid.NewGuid():N}.tmp");
            var content = string.Join(
                '\n',
                records.OrderBy(pair => pair.Key, StringComparer.Ordinal).Select(pair => $"{pair.Key}={pair.Value}")) + "\n";
            await File.WriteAllTextAsync(temp, content, Encoding.UTF8, token).ConfigureAwait(false);

            if (beforeCommit is not null)
                await beforeCommit(id, oldVersion, token).WaitAsync(token).ConfigureAwait(false);
            if (token.IsCancellationRequested)
                return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);

            File.Move(temp, dataPath, overwrite: true);
            temp = null;
            return new RefreshResult(RefreshStatus.Ok, newVersion);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return new RefreshResult(RefreshStatus.DeadlineExceeded, 0);
        }
        catch
        {
            return new RefreshResult(RefreshStatus.Failed, 0);
        }
        finally
        {
            if (temp is not null)
            {
                try
                {
                    File.Delete(temp);
                }
                catch
                {
                }
            }
        }
    }

    private static async Task<FileStream> AcquireLockAsync(string path, CancellationToken token)
    {
        for (var attempt = 0; attempt < MaxLockAttempts; attempt++)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None);
            }
            catch (IOException ex) when (IsSharingViolation(ex))
            {
                if (attempt == MaxLockAttempts - 1)
                    throw;
                await Task.Delay(LockRetryDelay, token).ConfigureAwait(false);
            }
        }
        throw new IOException("Lock unavailable.");
    }

    private static bool IsSharingViolation(IOException ex)
    {
        var code = ex.HResult & 0xFFFF;
        return code is 32 or 33;
    }

    private static async Task<Dictionary<string, long>> ReadAsync(string path, CancellationToken token)
    {
        var records = new Dictionary<string, long>(StringComparer.Ordinal);
        if (!File.Exists(path))
            return records;

        if (new FileInfo(path).Length > 256) throw new InvalidDataException("Oversized synthetic data.");
        var text = await File.ReadAllTextAsync(path, token).ConfigureAwait(false);
        if (text.Length == 0)
            throw new InvalidDataException("Data file is empty.");

        var lines = text.Split('\n');
        var count = lines.Length;
        if (count > 0 && lines[count - 1].Length == 0)
            count--;
        if (count == 0)
            throw new InvalidDataException("Data file is empty.");

        for (var i = 0; i < count; i++)
        {
            var line = lines[i].TrimEnd('\r');
            if (line.Length == 0)
                throw new InvalidDataException("Data file contains an empty line.");
            var separator = line.IndexOf('=');
            if (separator <= 0 || separator != line.LastIndexOf('='))
                throw new InvalidDataException("Data line is malformed.");
            var id = line[..separator];
            if (id is not ("a" or "b"))
                throw new InvalidDataException("Data line has an unknown id.");
            if (!long.TryParse(line[(separator + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var version))
                throw new InvalidDataException("Data line has an invalid version.");
            if (!records.TryAdd(id, version))
                throw new InvalidDataException("Data file has a duplicate id.");
        }
        return records;
    }
}
