using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using DshProxy.Core;
using DshProxy.Runtime;

namespace DshProxy.Cli;

[SupportedOSPlatform("windows")]
internal static class PacRehearsal
{
    const string Relay="192.0.2.40";
    static readonly Block[] Blocks=[new("deny.bilibili.com","suffix"),new("exact.invalid","exact")];
    static IEnumerable<(string Id,string Host)> Cases(){
        (string,string)[] fixedCases=[
            ("cn","www.qq.com"),("cn-video","api.bilibili.com"),("general","site.invalid"),
            ("ai","api.openai.com"),("ai-root","chatgpt.com"),("ai-dot","API.OPENAI.COM."),
            ("ai-lookalike","api.openai.com.evil.invalid"),("ai-suffix","notopenai.com"),
            ("store","store.steampowered.com"),("community","steamcommunity.com"),
            ("login","login.steampowered.com"),("cm","cm.steamserver.net"),("cm2","steamconnect.net"),
            ("dl","cdn.steamcontent.com"),("edge","dl.steam.clngaa.com"),("dl-cn","files.steam.nsclouds.cn"),
            ("dl-local","xz.pphimalayanrt.com"),("dl-sub","x.xz.pphimalayanrt.com"),
            ("game-auth","auth.gaijinent.com"),("be-cdn","cdn.battleye.com"),
            ("new-game-web","unregistered-game.invalid"),("relay",Relay),("relay-other","192.0.2.41"),
            ("relay-name",Relay+".evil.invalid"),("denied","sub.deny.bilibili.com"),
            ("deny-exact","exact.invalid"),("not-denied","child.exact.invalid"),
            ("ten","10.0.0.10"),("loop","127.0.0.8"),("lan","192.168.2.8"),("link","169.254.1.1"),
            ("outside-low","172.15.255.255"),("outside-high","172.32.0.0"),("fake-10","10.game.invalid"),
            ("fake-127","127.example.invalid"),("fake-192","192.168.1.1.other.invalid"),
            ("fake-172","172.16.example.invalid"),("fake-local","localhost.evil.invalid"),
            ("local-dot","host.lan."),("cn-dot","www.bilibili.com."),("store-dot","store.steampowered.com."),
            ("v6-loop","[::1]"),("v6-ula","[fd41::11]"),("v6-link","[fe80::2]"),
            ("v6-public","[2001:db8::40]"),("v6-map-lan","[::ffff:192.168.12.8]"),
            ("v6-map-public","[::ffff:192.0.2.40]"),("v6-hex","[::ffff:c0a8:101]"),
            ("bad-local","a.internal"),("single","goog")
        ];
        foreach(var row in fixedCases)yield return row;
        for(int n=16;n<=31;n++)yield return ("lan-"+n,"172."+n+".3.4");
    }
    static string Url(string host)=>"https://"+host+"/";
    static string Reference(Policy p,Entry entry,int token,int reject,bool exception){
        if(exception&&entry!=Entry.Desktop)throw new InvalidOperationException();
        var js=Compiler.Script(p,entry,Mode.Compatible)
            .Replace(Compiler.Endpoint(entry),"127.0.0.1:"+token,StringComparison.Ordinal)
            .Replace("192.0.2.1:1","127.0.0.1:"+reject,StringComparison.Ordinal);
        if(!exception)return js;
        // A single documentation address in this negative control only.
        // No process, lease, history or arbitrary address enters the compiler.
        const string signature="function FindProxyForURL(url, host) {";
        if(!js.Contains(signature,StringComparison.Ordinal))throw new InvalidDataException();
        return js.Replace(signature,signature+" if (host==='192.0.2.40') return 'DIRECT';",StringComparison.Ordinal);
    }
    sealed record Row(string Id,string Rule,string Plan,string Desktop,string Phone,string Current,string Candidate,
        string Legacy,bool Match);
    sealed record Change(string Stage,string Actual,uint Error,int Fetches,int Withdrawn);
    sealed record Receipt(string Id,string Client,string Selected,string Receiver,string ReceiverId,int Status,
        int Origin,int Counter,int OriginConnections,bool Correlated,bool Match);
    sealed record Detail(string Stage,string Expected,string Actual,uint Error);
    sealed class Counters : IAsyncDisposable
    {
        readonly List<PacFixture> owned=[];
        internal PacFixture Add(PacFixture.Kind kind){
            var x=new PacFixture(kind);owned.Add(x);return x;
        }
        internal PacFixture Script(string? body){
            var x=Add(PacFixture.Kind.Script);x.Publish(body);return x;
        }
        public async ValueTask DisposeAsync(){
            foreach(var x in owned.AsEnumerable().Reverse())await x.DisposeAsync();
        }
        internal bool Closed=>owned.Count!=0&&owned.All(x=>x.Stopped);
    }
    internal static async Task<int> Run(Policy p){
        using var expiry=new CancellationTokenSource(TimeSpan.FromSeconds(70));
        ConsoleCancelEventHandler cancel=(_,e)=>{e.Cancel=true;expiry.Cancel();};
        Console.CancelKeyPress+=cancel;
        var pool=new Counters();
        try{
            object report;bool ok;
            await using(pool){(report,ok)=await Measure(p,pool,expiry.Token);}
            Console.WriteLine(Request.Json(new{schema="pac-rehearsal.v1",product=typeof(PacRehearsal).Assembly.GetName().Version!.ToString(3),
                completed=ok&&pool.Closed,decision="retain_v1",scope="synthetic_loopback",closed=pool.Closed,systemChanged=false,deployable=false,
                blocker="authenticated_system_entry_unavailable",keepExisting=true,dynamicEnabled=false,
                game="native_unconfigured",uuOwnership="unknown",browser="untested",report}));
            return ok&&pool.Closed?3:1;
        }catch(Exception e){
            Console.WriteLine(Request.Json(new{schema="pac-rehearsal.v1",completed=false,scope="synthetic_loopback",
                closed=pool.Closed,systemChanged=false,deployable=false,reason=e.GetType().Name}));
            return 1;
        }finally{Console.CancelKeyPress-=cancel;}
    }
    static async Task<(object,bool)> Measure(Policy p,Counters pool,CancellationToken ct){
        var origin=pool.Add(PacFixture.Kind.Origin);
        var general=pool.Add(PacFixture.Kind.Challenge);
        var dedicated=pool.Add(PacFixture.Kind.Challenge);
        var deny=pool.Add(PacFixture.Kind.Deny);
        var baseline=pool.Add(PacFixture.Kind.Challenge);
        var v1=Reference(p,Entry.Desktop,baseline.Port,deny.Port,true);
        var phone=Reference(p,Entry.Phone,baseline.Port,deny.Port,false);
        var current=Reference(p,Entry.Desktop,baseline.Port,deny.Port,false);
        var candidate=PacPlan.Candidate(p,general.Port,dedicated.Port,deny.Port,Blocks);
        if(!v1.Contains(Relay)||new[]{phone,current,candidate}.Any(s=>s.Contains(Relay))||
           candidate.Contains("; DIRECT")||candidate.Contains(baseline.Address))throw new InvalidDataException();
        var desktop=pool.Script(v1);
        var mobile=pool.Script(phone);
        var initial=pool.Script(current);
        var proposed=pool.Script(candidate);
        var digests=new{desktop=desktop.Hash,phone=mobile.Hash,current=initial.Hash,candidate=proposed.Hash};
        var routes=new Dictionary<string,string>{
            [general.Address]="general",[dedicated.Address]="dedicated",[deny.Address]="refuse",
            [baseline.Address]="proxy",["DIRECT"]="native"
        };
        string Read(WinPac.Answer result)=>result.Error!=0?"error":
            string.Join("+",result.Routes.Select(s=>routes.GetValueOrDefault(s,"unknown")));
        using var reader=new WinPac();
        var problems=new List<Detail>();
        var rows=new List<Row>();
        var counts=new Dictionary<string,int>();
        var changes=new List<Change>();
        var sends=new List<Receipt>();
        int failures=0;
        void Fail(string phase,string expected,string actual,uint error=0){
            failures++;
            if(problems.Count<16)problems.Add(new(phase,expected,actual,error));
        }
        string Expect(string domain,Entry entry)=>p.Match(Host.Parse(domain)).Client(entry,Mode.Compatible) switch{
            Pac.D=>"native",Pac.F=>"proxy+native",Pac.P=>"proxy",_=>"refuse"};
        async Task<string> Check(string id,PacFixture source,string host,string expected){
            ct.ThrowIfCancellationRequested();
            var r=await reader.Resolve(source.Script,Url(host),ct);
            var value=Read(r);
            if(value!=expected)Fail(id,expected,value,r.Error);
            return value;
        }
        // This must be first. Resolving another script can disturb a cached
        // answer for the last URL and hide a held DIRECT decision.
        var single=await SingleUrl(pool,baseline,ct,Read);
        if(!single.Measured)Fail("single_url","complete","not_confirmed");
        foreach(var (id,host) in Cases()){
            int before=failures;
            string want=Expect(host,Entry.Desktop);
            var plan=PacPlan.Decide(p,host,Blocks);
            var a=await Check(id+"/desktop",desktop,host,host==Relay?"native":want);
            var b=await Check(id+"/phone",mobile,host,Expect(host,Entry.Phone));
            var c=await Check(id+"/current",initial,host,want);
            var d=await Check(id+"/candidate",proposed,host,plan.Action);
            var legacy=reader.Legacy(proposed.Script,Url(host));
            if(Read(legacy)!=plan.Action)Fail(id+"/legacy",plan.Action,Read(legacy),legacy.Error);
            rows.Add(new(id,plan.Rule,plan.Action,a,b,c,d,Read(legacy),before==failures));
            if(id is "cn" or "general" or "ai" or "store" or "dl" or "denied" or "cm" or "new-game-web"){
                if(before!=failures)continue;
                var counter=d switch{"dedicated"=>dedicated,"general"=>general,"refuse"=>deny,_=>null};
                foreach(string client in new[]{"winhttp38","winhttp39","managed-http","managed-connect"}){
                    if(client=="managed-connect"&&counter==null)continue;
                    var token=Guid.NewGuid().ToString("N");
                    int direct=origin.Hits,opens=origin.Connections,proxied=general.Hits+dedicated.Hits+deny.Hits;
                    var choice=client=="winhttp38"?legacy:await reader.Resolve(proposed.Script,Url(host),ct);
                    var status=client.StartsWith("winhttp",StringComparison.Ordinal)
                        ?WinPac.SendLocal(origin,counter,choice,client=="winhttp39",token)
                        :await WinPac.ManagedLocal(origin,counter,choice,client=="managed-connect",token,ct);
                    int hit=origin.Hits-direct,other=general.Hits+dedicated.Hits+deny.Hits-proxied;
                    int attempts=origin.Connections-opens;
                    var seen=new[]{origin,general,dedicated,deny}.Where(s=>s.Last==token).ToArray();
                    var actual=seen.Length==1?seen[0]:null;
                    var received=actual==origin?"native":actual==null?"unknown":routes[actual.Address];
                    bool correlated=actual!=null&&hit+other==1;
                    bool match=correlated&&actual==(counter??origin)&&
                        (counter==null?status==204&&hit==1&&attempts==1:status==(d=="refuse"?403:407)&&attempts==0&&other==1);
                    // A local bypass is evidence of a blocked path, never a success
                    // for that proxy. Keep the failed row, receiver and counts.
                    bool bypass=client.StartsWith("winhttp",StringComparison.Ordinal)&&counter!=null&&
                        correlated&&actual==origin&&status==204&&attempts==1&&other==0;
                    if(!match&&!bypass)Fail(id+"/"+client,d,received+"/"+status);
                    sends.Add(new(id,client,d,received,actual?.Label??"",status,hit,other,attempts,correlated,match));
                }
            }
        }
        var all=p.Rules.SelectMany(r=>r.Domains).SelectMany(d=>new[]{d,"child."+d}).Distinct(StringComparer.Ordinal).ToArray();
        int pass=0;
        foreach(string domain in all){
            var plan=PacPlan.Decide(p,domain,Blocks);
            var actual=await Check("corpus/"+plan.Rule,proposed,domain,plan.Action);
            if(actual==plan.Action)pass++;
            counts[plan.Action]=counts.GetValueOrDefault(plan.Action)+1;
        }
        if(all.Length<400||sends.Count!=29||new[]{initial,mobile,desktop,proposed}.Any(s=>s.Hits==0)||baseline.Hits!=0)
            Fail("completeness","all","missing");
        var fallback=reader.Legacy(initial.Script,Url("site.invalid"));
        string legacyFallback=Read(fallback);
        if(legacyFallback is not ("proxy" or "proxy+native"))Fail("legacy_shape","proxy",legacyFallback,fallback.Error);

        async Task Cache(WinPac handle,string phase,PacFixture source,string[] permitted,bool fresh=false,string host=Relay){
            var actual=await handle.Resolve(source.Script,Url(host),ct,fresh);
            string route=Read(actual);
            changes.Add(new(phase,route,actual.Error,source.Hits,source.Missing));
            if(!permitted.Contains(route))Fail(phase,string.Join("/",permitted),route,actual.Error);
        }
        // Observe cache behavior instead of assuming that new bytes or flags
        // invalidate a result. All URL changes are confined to this process.
        await Cache(reader,"original",desktop,["native"]);
        desktop.Publish(current);
        await Cache(reader,"edited_same_url",desktop,["native","proxy+native"]);
        await Cache(reader,"edited_cache_flags",desktop,["native","proxy+native"],true);
        using(var reopened=new WinPac())
            await Cache(reopened,"edited_new_session",desktop,["native","proxy+native"]);
        await Cache(reader,"static_new_url",initial,["proxy+native"]);
        await Cache(reader,"candidate_new_url",proposed,["general"]);
        var expired=pool.Script(v1);
        await Cache(reader,"replayed_old_body",expired,["native"]);
        var revision=pool.Script(PacPlan.Candidate(p,general.Port,dedicated.Port,deny.Port,[new("site.invalid","exact")]));
        await Cache(reader,"deny_new_revision",revision,["refuse"],true,"site.invalid");
        await Cache(reader,"ai_new_revision",revision,["dedicated"],true,"api.openai.com");
        proposed.Publish(null);
        await Cache(reader,"withdraw_warm",proposed,["dedicated","error"],false,"api.openai.com");
        var retired=pool.Script(null);
        using(var cold=new WinPac())
            await Cache(cold,"withdraw_cold",retired,["error"],true,"api.openai.com");
        if(retired.Missing==0)Fail("withdraw","410","no_attempt");
        // Hold the port exclusively without listening. A real failed fetch
        // cannot accidentally hit a different service that reused a free port.
        using(var absent=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){ExclusiveAddressUse=true}){
            absent.Bind(new IPEndPoint(IPAddress.Loopback,0));
            var unused=((IPEndPoint)absent.LocalEndPoint!).Port;
            if(unused<20000)throw new InvalidOperationException();
            using var cold=new WinPac();
            var failure=await cold.Resolve($"http://127.0.0.1:{unused}/{Guid.NewGuid():N}.pac",Url("api.openai.com"),ct);
            changes.Add(new("no_listener",Read(failure),failure.Error,0,0));
            if(failure.Error==0)Fail("no_listener","error",Read(failure));
        }
        // Restore the static, non-dynamic baseline at a new URL, then restart
        // resolution. No system proxy settings are read, written or restored.
        using(var restart=new WinPac()){
            var restored=pool.Script(current);
            await Cache(restart,"restore_numeric",restored,["proxy+native"]);
            await Cache(restart,"restore_ai",restored,["proxy"],false,"api.openai.com");
            if(restored.Hash!=digests.current||restored.Hits==0)Fail("restore","static","mismatch");
        }
        var timed=await QueryVersions(reader,pool,v1,current,ct,Read);
        if(!timed.Measured)Fail("query_and_expiry","complete","not_confirmed");
        return (new{resolver="WinHttpGetProxyForUrlEx",legacy="WinHttpGetProxyForUrl",legacyFallback,
            revision=p.Version(Mode.Compatible),digests,rows,corpus=new{total=all.Length,pass,counts},
            transport="loopback_counters_only",sends,changes,single,timed,compatibilityFailures=sends.Count(x=>!x.Match),failures,problems},failures==0);
    }

    sealed record Query(string Phase,int QueryId,string Api,string Action,int Fetches,uint Error,long RemainingMs);
    sealed record IsolatedCache(bool Measured,bool NoRefetch,bool ExpiredEverywhere,Query[] Samples);
    static async Task<IsolatedCache> SingleUrl(Counters pool,PacFixture baseline,CancellationToken ct,
        Func<WinPac.Answer,string> read){
        using var shared=new WinPac();
        var slot=pool.Script(null);
        var old=slot.Script;
        var log=new List<Query>();
        const string second="203.0.113.42";
        long end=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()+3500;
        slot.Publish("function FindProxyForURL(url,host){if((host==='192.0.2.40'||host==='203.0.113.42')&&"+
            "(new Date()).getTime()<"+end+")return 'DIRECT';return 'PROXY "+baseline.Address+"';}");
        async Task Both(string step,WinPac session,string host=Relay,bool flags=false,bool advance=false){
            var uri=advance?slot.Script:old;
            void Note(string api,WinPac.Answer answer)=>log.Add(new(step,advance?2:1,api,read(answer),slot.Hits,
                answer.Error,end-DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
            Note("classic",session.Legacy(uri,Url(host),flags));
            Note("extended",await session.Resolve(uri,Url(host),ct,flags));
        }
        await Both("before",shared);
        int initial=slot.Hits;
        long wait=end-DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()+500;
        if(wait is <=0 or >4300)throw new InvalidOperationException();
        await Task.Delay((int)wait,ct);
        await Both("expired",shared);
        using(var next=new WinPac())await Both("expired_new_session",next);
        await Both("expired_no_cache_flags",shared,flags:true);
        await Both("unseen_address",shared,second);
        await Both("original_again",shared);
        bool noRefetch=slot.Hits==initial;
        slot.Advance();
        await Both("new_query",shared,advance:true);
        await Both("old_query_again",shared);
        bool measured=initial>0&&log.Count==16&&log.All(x=>x.Error==0&&
            (x.Phase=="before"?x.Action=="native"&&x.RemainingMs>0:x.RemainingMs<0&&(x.Action is "proxy" or "native")));
        return new(measured,noRefetch,log.Skip(2).All(x=>x.Action=="proxy"),log.ToArray());
    }
    sealed record CacheProof(bool Measured,bool ClassicExpired,bool WarmExpired,bool FreshExpired,
        bool NoRefetch,bool HeldConnectionAlive,Query[] Samples);
    // Only an offline counterexample on a reserved address. The active test
    // never reads UU state, installs a PAC or confers a real direct exemption.
    static async Task<CacheProof> QueryVersions(WinPac shared,Counters pool,string example,string revoked,
        CancellationToken ct,Func<WinPac.Answer,string> read){
        // Hold one real, independent synthetic stream across a query change
        // and expiry. PAC evaluation has no authority over this socket.
        using var held=new TcpListener(IPAddress.Loopback,0);
        held.Server.ExclusiveAddressUse=true;
        held.Start(1);
        var port=((IPEndPoint)held.LocalEndpoint).Port;
        if(port<20000)throw new InvalidOperationException();
        using var client=new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback,port,ct);
        using var peer=await held.AcceptTcpClientAsync(ct);
        if(!peer.Client.RemoteEndPoint!.Equals(client.Client.LocalEndPoint))throw new InvalidOperationException();
        held.Stop();
        async Task<bool> Transfer(){
            var challenge=Guid.NewGuid().ToByteArray();
            var bytes=new byte[challenge.Length];
            await client.GetStream().WriteAsync(challenge,ct);
            await peer.GetStream().ReadExactlyAsync(bytes,ct);
            return challenge.SequenceEqual(bytes);
        }
        bool alive=await Transfer();
        var slot=pool.Script(example);
        var one=slot.Script;
        List<Query> log=[];
        long deadline=0;
        bool ok=true;
        var warm=pool.Script(null);
        async Task Pair(string phase,WinPac api,int version,string address,string expected,string host=Relay){
            var old=api.Legacy(address,Url(host),false);
            var observed=version==4?warm:slot;
            int downloads=observed.Hits;
            long remaining=deadline==0?0:deadline-DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var full=await api.Resolve(address,Url(host),ct,false);
            log.Add(new(phase,version,"classic",read(old),downloads,old.Error,remaining));
            log.Add(new(phase,version,"extended",read(full),observed.Hits,full.Error,
                deadline==0?0:deadline-DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
            if(expected=="observe"){
                ok&=read(old) is "native" or "proxy"&&read(full) is "native" or "proxy+native";
            }else ok&=read(old)==expected&&read(full)==(expected=="proxy"?"proxy+native":expected);
        }
        await Pair("original",shared,1,one,"native");
        slot.Publish(revoked);
        await Pair("edited",shared,1,one,"observe");
        using(var next=new WinPac())await Pair("edited_fresh",next,1,one,"observe");
        slot.Advance();
        await Pair("new_query",shared,2,slot.Script,"proxy");
        using(var next=new WinPac())await Pair("new_query_fresh",next,2,slot.Script,"proxy");
        await Pair("retained_original",shared,1,one,"observe");
        slot.Advance();
        deadline=DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()+3700;
        const string check="if (host==='192.0.2.40')";
        if(!example.Contains(check,StringComparison.Ordinal))throw new InvalidDataException();
        const string second="203.0.113.42";
        var rule=example.Replace(check,"if ((host==='192.0.2.40'||host==='203.0.113.42') && (new Date()).getTime()<"+deadline+")",StringComparison.Ordinal);
        // v=3 is deliberately evaluated by the classic API alone. v=4 uses
        // identical bytes with the extended resolver, in its own URL namespace.
        slot.Publish(rule);
        for(int i=0;i<3;i++)warm.Advance();
        warm.Publish(rule);
        string Classic(string phase,WinPac api,string host=Relay){
            var result=api.Legacy(slot.Script,Url(host),false);
            log.Add(new(phase,3,"classic",read(result),slot.Hits,result.Error,deadline-DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
            return read(result);
        }
        ok&=Classic("before",shared)=="native"&&Classic("second_control_before",shared,second)=="native";
        await Pair("warm_before",shared,4,warm.Script,"native");
        int count=slot.Hits+warm.Hits;
        long delay=deadline-DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()+500;
        if(delay is <=0 or >4500)throw new InvalidOperationException();
        await Task.Delay((int)delay,ct);
        // First test the previously looked-up address, then a new one under
        // the same condition. Preserve stale results, including on a new handle.
        await Pair("warm_expired",shared,4,warm.Script,"observe");
        using(var next=new WinPac())await Pair("warm_expired_fresh",next,4,warm.Script,"observe");
        await Pair("first_lookup_after_expiry",shared,4,warm.Script,"observe",second);
        await Pair("warm_recheck",shared,4,warm.Script,"observe");
        string after=Classic("expired",shared);
        string afterNew;
        using(var next=new WinPac())afterNew=Classic("expired_fresh",next);
        bool noRefetch=count==slot.Hits+warm.Hits;
        await Pair("original_after_expiry",shared,1,one,"observe");
        alive&=await Transfer();
        bool allWarm=log.Where(x=>x.Phase.StartsWith("warm_",StringComparison.Ordinal)&&x.Phase!="warm_before")
            .All(x=>x.Action is "proxy" or "proxy+native");
        bool first=log.Where(x=>x.Phase=="first_lookup_after_expiry").All(x=>x.Action is "proxy" or "proxy+native");
        ok&=log.All(x=>x.Error==0)&&alive&&log.Where(x=>x.Phase is "before" or "warm_before").All(x=>x.RemainingMs>0)&&
            log.Where(x=>x.Phase.Contains("expired")||x.Phase=="first_lookup_after_expiry").All(x=>x.RemainingMs<0);
        return new(ok,after=="proxy"&&afterNew=="proxy",allWarm,first,noRefetch,alive,log.ToArray());
    }
}
