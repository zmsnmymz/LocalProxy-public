using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Security;
using DshProxy.Core;
using DshProxy.Runtime;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// One plan owns one monotonic deadline. Only the first stop signal can classify a cancelled read.
internal sealed class DownloadLimit : IDisposable
{
    readonly CancellationTokenSource end=new(),deadline=new(),idle=new();
    readonly CancellationTokenRegistration userRegistration;
    readonly OwnedCore owner;
    readonly DownloadBudget budget;
    readonly Stopwatch elapsed=Stopwatch.StartNew();
    string? source;
    internal string? Source=>Volatile.Read(ref source);
    internal CancellationToken Token=>end.Token;
    internal DownloadLimit(OwnedCore owner,DownloadBudget budget,CancellationToken user,Func<string?> reason){
        this.owner=owner;this.budget=budget;
        userRegistration=user.Register(()=>Stop(reason()??"shutdown"));
        deadline.Token.Register(()=>Stop("deadline"));
        idle.Token.Register(()=>Stop("no_progress"));
        deadline.CancelAfter(TimeSpan.FromSeconds(budget.Seconds));
        owner.Lost+=Lost;
    }
    void Lost()=>Stop("core_exit");
    void Stop(string cause){
        if(Interlocked.CompareExchange(ref source,cause,null)==null){
            try{end.Cancel();}catch(ObjectDisposedException){}
        }
    }
    internal void Check(){
        if(owner.ExitedUnexpectedly)Lost();
        if(elapsed.Elapsed.TotalSeconds>=budget.Seconds)Stop("deadline");
        Token.ThrowIfCancellationRequested();
    }
    internal void Progress(){Check();idle.CancelAfter(TimeSpan.FromSeconds(budget.IdleSeconds));}
    internal void PauseIdle()=>idle.CancelAfter(Timeout.Infinite);
    internal DownloadFailure Failure(Exception ex,string stage){
        if(owner.ExitedUnexpectedly)Lost();
        return DownloadFailure.Classify(ex,Source,stage);
    }
    public void Dispose(){
        owner.Lost-=Lost;
        userRegistration.Dispose();deadline.Dispose();idle.Dispose();end.Dispose();
    }
}

internal static class Comparison
{
    internal const string Host="speed.cloudflare.com";
    static string Target(bool lab,DownloadBudget budget)=>lab?(budget.Requests==1?ExplicitPolicy.Download:"probe.invalid"):Host;
    internal static object Describe(bool lab,DownloadBudget b,string? family,string path)=>new{
        requests=b.Requests,perNode=1,maxBodyBytes=b.Bytes*b.Requests,totalSeconds=b.Seconds,idleSeconds=b.IdleSeconds,
        family,path,sampleBytes=b.Bytes,endpoint=lab?Target(true,b):path=="entry"?"fixed_https_download":"https://"+Host+"/__down?bytes="+b.Bytes,
        redirects=false,retries=0,changeSelection=false,stopOn="cancel_timeout_error_owner_change"};

    internal sealed record Result(object Data,string Outcome,string Stage,DownloadFailure? Failure);
    internal static async Task<Result> Sample(SwitchCore core,LoopStation? station,int index,string id,string family,
        DownloadBudget budget,DownloadLimit limit,string path,EntryGate? gate,Action ensure){
        var ct=limit.Token;
        bool lab=station!=null;
        int bytes=0;
        int? status=null;
        double? connect=null,headers=null,last=null;
        var started=DateTimeOffset.UtcNow;
        var clock=Stopwatch.StartNew();
        string stage="connect",framing="unknown";
        Result Finish(string outcome,DownloadFailure? failure=null){
            double total=clock.Elapsed.TotalMilliseconds;
            var rates=DownloadBudget.Rates(outcome,bytes,budget.Bytes,total,headers);
            return new(new{path,node=id,upstreamFamily=family,exitFamily="unknown",sameExit=(bool?)null,
                startedAt=started,at=DateTimeOffset.UtcNow,source=lab?"signed_loopback":"bounded_https",
                stage,outcome,complete=outcome=="complete",expectedBytes=budget.Bytes,bytes,httpStatus=status,framing,
                connectMs=connect,responseHeadersMs=headers,lastProgressMs=last,totalMs=total,
                cancelSource=failure?.CancelSource,errorCategory=failure?.Category,
                socketError=failure?.SocketError,socketName=failure?.SocketName,
                endToEndMbps=rates.Overall,bodyMbps=rates.Body},outcome,stage,failure);
        }
        try{
            var route=core.Routing!;
            limit.Check();Require(lab==route.Policy.Test&&core.Intact());
            using var tcp=path switch{
                "entry" when gate!=null&&budget.Requests==1=>await gate.OpenDownload(core,index,ct),
                "kernel"=>await core.Dial(route.Map(Target(lab,budget)),ct,index),
                _=>throw new InvalidOperationException()
            };
            connect=clock.Elapsed.TotalMilliseconds;
            stage="tls";
            using var tls=lab?null:new SslStream(tcp.GetStream());
            Stream s=(Stream?)tls??tcp.GetStream();
            if(tls!=null)await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions{TargetHost=Host},ct);
            stage="request";ensure();
            var challenge=SwitchCore.RandomHex();
            if(lab)await Send(s,challenge+(budget.Bytes==DownloadBudget.Large?":large\n":":sample\n"),ct);
            else await Send(s,$"GET /__down?bytes={budget.Bytes} HTTP/1.1\r\nHost: {Host}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",ct);
            stage="headers";limit.Progress();
            var lines=(await Read(s,ct,true)).Split("\r\n");
            headers=clock.Elapsed.TotalMilliseconds;
            var first=lines[0].Split(' ',3);
            if(first.Length<2||first[0]!="HTTP/1.1"||first[1].Length!=3||!first[1].All(char.IsAsciiDigit))
                throw new InvalidDataException();
            status=int.Parse(first[1],CultureInfo.InvariantCulture);
            if(status!=200)return Finish("http_status",new("http_status",null,null,null));
            string? Field(string name){
                string? value=null;
                foreach(var line in lines.Skip(1)){
                    int sep=line.IndexOf(':');
                    if(sep<1||line.AsSpan(0,sep).ContainsAny(' ','\t'))throw new InvalidDataException();
                    if(!line.StartsWith(name+":",StringComparison.OrdinalIgnoreCase))continue;
                    if(value!=null)throw new InvalidDataException();
                    value=line[(sep+1)..].Trim();
                }
                return value;
            }
            if(lab&&!station!.CheckSample(challenge,Field("Proof")??"",index))throw new InvalidDataException();
            var length=Field("Content-Length");var transfer=Field("Transfer-Encoding");
            if(Field("Content-Encoding") is not (null or "identity"))throw new InvalidDataException();
            if(length==budget.Bytes.ToString(CultureInfo.InvariantCulture)&&transfer==null)framing="length";
            else if(budget.Requests==1&&length==null&&string.Equals(transfer,"chunked",StringComparison.OrdinalIgnoreCase))framing="chunked";
            else throw new InvalidDataException();
            stage="body";limit.Progress();
            var buffer=new byte[65536];
            async Task Receive(int count){
                while(count>0){
                    int n=await s.ReadAsync(buffer.AsMemory(0,Math.Min(buffer.Length,count)),ct);
                    if(n==0)throw new EndOfStreamException();
                    bytes+=n;count-=n;last=clock.Elapsed.TotalMilliseconds;
                    station?.BodyStarted?.TrySetResult();
                    limit.Progress();
                }
            }
            if(framing=="length")await Receive(budget.Bytes);
            else{
                // Bounded chunk metadata. Reject ambiguous framing, trailers and over-budget data.
                for(int chunks=0;;chunks++){
                    if(chunks>8192)throw new InvalidDataException();
                    var line=await ChunkLine(s,ct);
                    if(line.Length is 0 or >8||!line.All(char.IsAsciiHexDigit)||
                       !int.TryParse(line,NumberStyles.HexNumber,CultureInfo.InvariantCulture,out int size)||
                       size<0||size>budget.Bytes-bytes)throw new InvalidDataException();
                    if(size==0){
                        if(await ChunkLine(s,ct)!="")throw new InvalidDataException();
                        if(bytes!=budget.Bytes)throw new EndOfStreamException();
                        break;
                    }
                    await Receive(size);
                    if(await ChunkLine(s,ct)!="")throw new InvalidDataException();
                }
            }
            clock.Stop();limit.PauseIdle();limit.Check();
            ensure();
            stage="complete";
            return Finish("complete");
        }catch(Exception e){
            clock.Stop();
            var failure=limit.Failure(e,stage);
            return Finish(failure.Category,failure);
        }finally{limit.PauseIdle();}
    }
    static async Task<string> ChunkLine(Stream s,CancellationToken ct){
        byte[] buf=new byte[10];
        for(int i=0;i<buf.Length;i++){
            await s.ReadExactlyAsync(buf.AsMemory(i,1),ct);
            if(i>0&&buf[i-1]==13&&buf[i]==10)return System.Text.Encoding.ASCII.GetString(buf,0,i-1);
        }
        throw new InvalidDataException();
    }
}

internal sealed partial class Coordinator
{
    internal TaskCompletionSource? BetweenSamples,ContinueSamples;
    async Task<string> Compare(Request request,string op,CancellationToken ct){
        bool pair=request.Action=="compare";
        string path=pair?"kernel":request.Path!;
        var gate=path=="entry"?Link.Gateway:null;
        string[] ids=pair?[request.Node!,request.Other!]:[request.Node!];
        var budget=pair?DownloadBudget.Pair:DownloadBudget.Single(request.Family,
            Records.Single(x=>x.Id==ids[0]&&!x.Dedicated).Value.Family,request.Sample)!;
        var results=new List<object>();
        int started=0,completed=0;
        var owner=Link.Core!;
        int prior=Link.Ready,serial=Link.Serial;
        using var limit=new DownloadLimit(owner.OwnerProcess,budget,ct,()=>cancellationSource);
        var token=limit.Token;
        void Ensure(){
            limit.Check();
            Require(Link.Serial==serial&&Link.Core==owner&&prior==Link.Ready);
            Require((path=="entry"?Link.Gateway==gate:owner.Intact())&&DownloadIssue(request)==null);
        }
        string stage="preflight";
        string End(string reason,DownloadFailure? failure=null){
            measurement=new{type=request.Action,path,operation=op,started,completed,reason,stage,
                cancelSource=failure?.CancelSource??limit.Source,errorCategory=failure?.Category,
                socketError=failure?.SocketError,socketName=failure?.SocketName,budget=Comparison.Describe(Lab,budget,request.Family,path),samples=results};
            return reason switch{
                "measured"=>"measured","cancelled"=>"cancelled",
                "total_timeout" or "idle_timeout"=>"timeout",_=>"probe_failed"
            };
        }
        try{
            foreach(var id in ids){
                stage="preflight";limit.Check();
                if(DownloadIssue(request) is {} issue)return End(issue,new(issue,null,null,null));
                Ensure();
                if(await owner.ReadGroup(false,token)!=prior)return End("selection_changed",new("selection_changed",null,null,null));
                Ensure();
                int i=Records.FindIndex(n=>!n.Dedicated&&n.Id==id);
                Require(i>=0);
                started++;stage="sample";
                var sample=await Comparison.Sample(owner,Link.Station,i,id,Records[i].Value.Family,budget,limit,path,gate,Ensure);
                results.Add(sample.Data);
                if(sample.Outcome!="complete"){stage=sample.Stage;return End(sample.Outcome,sample.Failure);}
                completed++;
                stage="between";
                if(Lab&&pair&&started==1&&BetweenSamples!=null){
                    BetweenSamples.TrySetResult();await ContinueSamples!.Task.WaitAsync(token);
                }
            }
            stage="postflight";Ensure();Require(await owner.ReadGroup(false,token)==prior);Ensure();
            stage="complete";return End("measured");
        }catch(Exception ex){
            var failure=limit.Failure(ex,stage);
            return End(failure.Category,failure);
        }
    }
}
