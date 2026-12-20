using DshProxy.Core;
using System.Text;

namespace DshProxy.Runtime;

public sealed class PacResponder
{
    readonly byte[] desktop,phone;
    readonly SemaphoreSlim slots = new(4,4);
    public PacResponder(Policy p,Mode mode)
    {
        var b=Bundle.Build(p,mode);
        b.Verify(p);
        desktop=Encoding.UTF8.GetBytes(b.Desktop);
        phone=Encoding.UTF8.GetBytes(b.Phone);
    }
    public bool Ready => desktop.Length>0 && phone.Length>0;
    // In-memory adapter for the device authorization contract. No listener is created.
    public async Task<byte[]?> Request(Entry entry, bool loopback, Sharing sharing, Device? device,
        int bytes, Func<CancellationToken,Task> read, CancellationToken cancelled = default)
    {
        if(bytes is <0 or >8192 || (entry==Entry.Desktop ? !loopback :
            entry!=Entry.Phone || device==null || !sharing.Allows(device))) return null;
        if(!slots.Wait(0)) return null;
        try
        {
            using var limit=CancellationTokenSource.CreateLinkedTokenSource(cancelled);
            limit.CancelAfter(TimeSpan.FromMilliseconds(400));
            await read(limit.Token).WaitAsync(limit.Token);
            return (byte[])(entry==Entry.Desktop ? desktop : phone).Clone();
        }
        catch(OperationCanceledException) { return null; }
        finally {slots.Release();}
    }
}
