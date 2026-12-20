using System.IO;
using System.Net.Security;
using System.Security.Authentication;

namespace DshProxy.Desktop.Proxy;

// Let the platform parse the ClientHello. Stop in the selection callback,
// before providing any certificate or sending a TLS server response.
// Only the original bytes are sent to the end-to-end TLS peer.
internal sealed class HelloReader(Stream source):Stream
{
    sealed class Complete:Exception;
    readonly MemoryStream prefix=new();
    internal static async Task<byte[]> Capture(Stream stream,string host,CancellationToken ct){
        using var reader=new HelloReader(stream);
        using var tls=new SslStream(reader,true);
        bool matched=false;
        try{
            await tls.AuthenticateAsServerAsync((_,info,_,_)=>{
                matched=host.Equals(info.ServerName,StringComparison.OrdinalIgnoreCase)&&
                    (info.SslProtocols&(SslProtocols.Tls12|SslProtocols.Tls13))!=0;
                throw new Complete();
            },null,ct);
        }catch(Complete){}catch(AuthenticationException ex)when(ex.InnerException is Complete){}
        ct.ThrowIfCancellationRequested();
        if(!matched||reader.prefix.Length==0)throw new InvalidDataException();
        return reader.prefix.ToArray();
    }
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer,CancellationToken ct=default){
        int remaining=65536-(int)prefix.Length;
        if(remaining<=0)throw new InvalidDataException();
        int n=await source.ReadAsync(buffer[..Math.Min(remaining,buffer.Length)],ct);
        if(n>0)prefix.Write(buffer.Span[..n]);
        return n;
    }
    public override Task<int> ReadAsync(byte[] b,int off,int count,CancellationToken ct)=>ReadAsync(b.AsMemory(off,count),ct).AsTask();
    public override bool CanRead=>true;
    public override bool CanWrite=>true;
    public override bool CanSeek=>false;
    public override long Position{get=>throw new NotSupportedException();set=>throw new NotSupportedException();}
    public override long Length=>throw new NotSupportedException();
    public override void Write(byte[] b,int off,int count)=>throw new InvalidDataException();
    public override int Read(byte[] b,int off,int count)=>throw new InvalidDataException();
    public override void Flush(){}
    public override long Seek(long offset,SeekOrigin o)=>throw new NotSupportedException();
    public override void SetLength(long len)=>throw new NotSupportedException();
    protected override void Dispose(bool disposing){if(disposing)prefix.Dispose();base.Dispose(disposing);}
}
