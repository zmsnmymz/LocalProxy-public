using System.IO;

namespace DshProxy.Desktop.Proxy;

internal static class SyntheticBody
{
    internal static async Task WriteAsync(Stream stream,int bytes,int chunkBytes,int delayMs,CancellationToken ct){
        ArgumentNullException.ThrowIfNull(stream);
        if(!stream.CanWrite)throw new ArgumentException("Stream must be writable.",nameof(stream));
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(bytes,20_000_000);
        ArgumentOutOfRangeException.ThrowIfLessThan(chunkBytes,1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(chunkBytes,65536);
        ArgumentOutOfRangeException.ThrowIfNegative(delayMs);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(delayMs,1000);
        ct.ThrowIfCancellationRequested();
        if(bytes==0)return;
        byte[] block=new byte[Math.Min(bytes,chunkBytes)];
        for(int sent=0;sent<bytes;){
            if(sent>0 && delayMs>0)await Task.Delay(delayMs,ct);
            int n=Math.Min(block.Length,bytes-sent);
            await stream.WriteAsync(block.AsMemory(0,n),ct);
            sent+=n;
        }
    }
}
