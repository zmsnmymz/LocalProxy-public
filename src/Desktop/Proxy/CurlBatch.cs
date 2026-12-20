using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;
using DshProxy.Core;
using static DshProxy.Desktop.Proxy.Wire;

namespace DshProxy.Desktop.Proxy;

// The normal application key never leaves the desktop. The short-lived
// credential only works from this child, for the authorized proxy hosts.
internal sealed class CurlAccess(Process child,KernelJob job,string key,int port,Dictionary<string,AppRoute> routes)
{
    internal readonly string Basic=SwitchCore.Basic("batch:"+key);
    internal readonly int TargetPort=port;
    internal bool Owns(int peer,int entry)=>!child.HasExited&&Owner(peer,entry)==child.Id;
    internal bool Allows(string? host,bool ai)=>host!=null&&routes.TryGetValue(host,out var route)&&
        route.Action==(ai?"dedicated":"general");
    internal void Stop(){
        job.Dispose();
        if(!child.HasExited)child.WaitForExit(1500);
    }
}

internal sealed record CurlReceipt(int Index,int Http,int Connect,int Exit,int Size,int Connections,int Proxy)
{
    internal string Result=>Connect switch{
        403=>"denied",407=>"authentication",503=>"unavailable",
        _=>Exit switch{
            28=>"timeout",60=>"certificate",63=>"too_large",22=>"http_error",0=>Http switch{
                >=200 and <300=>"saved",>=300 and <400=>"redirect",_=>"no_response"},
            _=>"failed"}};
    internal static CurlReceipt Parse(string line){
        var v=line.Split(' ').Select(x=>int.Parse(x,NumberStyles.None,CultureInfo.InvariantCulture)).ToArray();
        Require(v.Length==7&&v[6]<=1);
        return new(v[0],v[1],v[2],v[3],v[4],v[5],v[6]);
    }
}
internal sealed record CurlReport(string Folder,CurlReceipt[] Results,int Completed,int Exit);

internal sealed partial class Coordinator
{
    // A consent snapshot is bound to one invocation, even if a later
    // connection reuses the same address, node, rules and application key.
    internal sealed class CurlBatch
    {
        const string Pin="3345339164CF384EFF527B6C3160FEA8D849A4231EC6CA80513E3A739E505168";
        readonly Coordinator owner;
        readonly EntryGate gate;
        readonly AppOrigin? lab;
        readonly int serial,version;
        readonly long epoch;
        readonly Block[] rules;
        readonly string[] urls,hosts;
        readonly Dictionary<string,AppRoute> routes=new(StringComparer.Ordinal);
        readonly string bypass;
        bool consumed;
        internal int Profiles {get;private set;}
        internal int Processes {get;private set;}
        internal AppRoute Route(int i)=>routes[hosts[i]];
        internal CurlBatch(Coordinator manager,IEnumerable<string> list,AppOrigin? origin=null){
            owner=manager;lab=origin;gate=owner.Link.Gateway??throw new InvalidOperationException();
            serial=owner.Link.Serial;version=owner.Version;epoch=owner.epoch;rules=owner.Rules;
            urls=list.Take(17).ToArray();
            var names=new List<string>();
            string Resolve(string host){
                names.Add(host);
                Require(lab==null||host.EndsWith(".invalid",StringComparison.Ordinal));
                if(!routes.TryGetValue(host,out var route)){
                    route=owner.ApplicationPath(host);
                    Require(route.Reason!="session_unavailable");
                    if(route.Action=="native")Require(owner.Policy.Accept(new(host,"suffix")));
                    routes.Add(host,route);
                }
                return route.Action;
            }
            Require(CurlBatchPolicy.TryPlan(urls,Resolve,out bypass));
            hosts=names.ToArray();
            Require(Current());
        }
        bool Current()=>owner.Lab==(lab!=null)&&owner.Policy.Test==owner.Lab&&
            (lab==null?owner.Link.Station==null:owner.Link.Station?.Application==lab&&
                lab.NativePort>=20000&&Owner(lab.NativePort)==Environment.ProcessId)&&
            owner.Link.Gateway==gate&&owner.Link.Serial==serial&&owner.Version==version&&owner.epoch==epoch&&
            owner.Rules==rules&&gate.Blocks==rules&&gate.Curl==null&&(gate.Open||gate.AiOpen)&&
            !owner.Busy&&!owner.Editing&&owner.CanManage()&&owner.Store?.Blocked==false&&
            owner.Link.Core?.Intact()==true&&Owner(gate.Port)==Environment.ProcessId&&
            routes.All(p=>owner.ApplicationPath(p.Key)==p.Value);

        // No per-request options apart from the URL and numbered output.
        // Lab DNS maps ALL names, including rejects, to the same native trap.
        byte[] Configuration(string key){
            Require(++Profiles==1);
            var s=new StringBuilder();
            foreach(var option in new[]{"silent","fail","globoff","http1.1","proto = \"=https\"","max-redirs = 0",
                "retry = 0","connect-timeout = 8","max-time = 25","max-filesize = 20971520","no-clobber",
                "proxy-basic","proxy = \""+gate.Address+"\"","proxy-user = \"batch:"+key+"\"",
                "noproxy = \""+bypass+"\"",
                "write-out = \"%{urlnum} %{http_code} %{http_connect} %{exitcode} %{size_download} %{num_connects} %{proxy_used}\\n\""})
                s.Append(option).Append('\n');
            if(lab!=null){
                s.Append("cacert = \"origin.pem\"\n");
                foreach(string h in routes.Keys)s.Append($"resolve = \"{h}:{lab.NativePort}:127.0.0.1\"\n");
            }
            for(int i=0;i<urls.Length;i++){
                var uri=new Uri(urls[i]);
                var port=lab==null?"":":"+lab.NativePort;
                s.Append($"url = \"https://{hosts[i]}{port}{uri.PathAndQuery}\"\noutput = \"item-{i+1:00}.part\"\n");
            }
            Require(s.Length<60000);
            return Encoding.ASCII.GetBytes(s.ToString());
        }

        internal async Task<CurlReport> Run(bool wrongKey=false){
            if(consumed||!Current()||wrongKey&&lab==null)throw new InvalidOperationException();
            consumed=true;
            var exe=EngineFile.Local(Path.Combine(Environment.SystemDirectory,"curl.exe"));
            using var file=File.OpenRead(exe);
            if(Convert.ToHexString(SHA256.HashData(file))!=Pin)
                throw new LineFailure("本机 curl 版本未经本版验证，未发送请求。请保留 Windows 更新。");
            var folder=EngineFile.Local(Path.Combine(AppContext.BaseDirectory,lab==null?"downloads":"smoke",
                "batch-"+Guid.NewGuid().ToString("N")));
            Require(!Path.Exists(folder));
            Directory.CreateDirectory(folder);
            if(lab!=null)File.WriteAllText(Path.Combine(folder,"origin.pem"),
                PemEncoding.WriteString("CERTIFICATE",Convert.FromBase64String(lab.PublicCert)));
            var key=SwitchCore.RandomHex();
            using var job=new KernelJob();
            using var output=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable,65536);
            CurlAccess? ticket=null;
            Process? child=null;
            try{
                child=job.LaunchCurl(exe,folder,Configuration(wrongKey?SwitchCore.RandomHex():key),output,p=>{
                    Require(++Processes==1&&Current());
                    ticket=new(p,job,key,lab?.NativePort??443,routes);
                    Require(Interlocked.CompareExchange(ref gate.Curl,ticket,null)==null);
                    if(lab!=null)lab.Client=p.Id;
                });
                using var timer=new CancellationTokenSource(TimeSpan.FromSeconds(26*urls.Length+5));
                using var reader=new StreamReader(output,Encoding.ASCII);
                await child.WaitForExitAsync(timer.Token);
                if(gate.Curl!=ticket)throw new OperationCanceledException();
                var rows=(await reader.ReadToEndAsync(timer.Token)).Split('\n',StringSplitOptions.RemoveEmptyEntries)
                    .Select(s=>CurlReceipt.Parse(s.TrimEnd('\r'))).ToArray();
                Require(rows.Length==urls.Length);
                int completed=0;
                var report=new List<string>{"item,route,result,proxy,connect,http,curl,bytes"};
                for(int i=0;i<rows.Length;i++){
                    var row=rows[i];
                    var action=Route(i).Action;
                    Require(row.Index==i&&row.Proxy==(action=="native"?0:1));
                    report.Add(FormattableString.Invariant($"{i+1},{action},{row.Result},{row.Proxy},{row.Connect},{row.Http},{row.Exit},{row.Size}"));
                    if(row.Result!="saved")continue;
                    Require(action!="reject"&&row.Connect==(action=="native"?0:200));
                    string part=Path.Combine(folder,$"item-{i+1:00}.part");
                    Require(new FileInfo(part).Length==row.Size);
                    File.Move(part,Path.ChangeExtension(part,"bin"),false);
                    completed++;
                }
                using(var stream=File.Open(Path.Combine(folder,"results.csv"),FileMode.CreateNew,FileAccess.Write))
                using(var writer=new StreamWriter(stream,Encoding.ASCII))
                    foreach(var item in report)writer.WriteLine(item);
                return new(folder,rows,completed,child.ExitCode);
            }finally{
                if(ticket!=null)Interlocked.CompareExchange(ref gate.Curl,null,ticket);
                job.Dispose();
                if(child!=null){if(!child.HasExited)child.WaitForExit(1500);child.Dispose();}
                if(lab!=null)lab.Client=0;
            }
        }
    }
}
