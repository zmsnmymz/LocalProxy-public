using System.Buffers.Binary;
using System.Net;
using System.Text.Json;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;

public sealed class GameSocketTests
{
    const int Game=451, Other=452, Server=453, Port=32419, Local=53219;
    static readonly HashSet<int> Selected=[Game,Other];
    static GameSocketTable Table(bool six,string mode="ok"){
        int width=six?56:24;
        int n=mode is "duplicate" or "ambiguous" or "twoListeners"?4:3;
        byte[] data=new byte[4+n*width];
        BinaryPrimitives.WriteInt32LittleEndian(data,n);
        void Set(int k,int state,int pid,int a,int b,bool foreign=false){
            var row=data.AsSpan(4+k*width,width);
            BinaryPrimitives.WriteInt32LittleEndian(row[(six?48:0)..],state);
            BinaryPrimitives.WriteInt32LittleEndian(row[(width-4)..],pid);
            var ip=six?IPAddress.IPv6Loopback:IPAddress.Loopback;
            ip.GetAddressBytes().CopyTo(row[(six?0:4)..]);
            (foreign?IPAddress.Parse(six?"2001:db8::1":"192.0.2.1"):ip).GetAddressBytes().CopyTo(row[(six?24:12)..]);
            BinaryPrimitives.WriteUInt16BigEndian(row[(six?20:8)..],(ushort)a);
            BinaryPrimitives.WriteUInt16BigEndian(row[(six?44:16)..],(ushort)b);
        }
        Set(0,mode=="closed"?1:2,mode=="wrongListener"?Other:Server,Port,0);
        Set(1,mode=="syn"?3:5,Game,Local,Port,mode=="foreign");
        Set(2,5,mode=="wrongPeer"?Other:Server,Port,mode=="crossed"?Local+1:Local);
        if(mode=="duplicate")Set(3,5,Server,Port,Local);
        if(mode=="ambiguous")Set(3,5,Other,Local,Port);
        if(mode=="twoListeners")Set(3,2,Other,Port,0);
        return GameSocketTable.Parse(data,six,false,Selected,Port);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EstablishedRequiresBothOwnersUniqueReversePairAndListener(bool six){
        var t=Table(six);
        Assert.Equal(1,t.Count(Game));
        Assert.Equal(0,t.Count(Server));
        Assert.Equal(1,t.Matches(Game,Server,Port));
        Assert.Equal(0,t.Matches(Other,Server,Port));
        Assert.Null(t.Matches(Game,Other,Port));
        Assert.Null(t.Matches(Game,Game,Port));
        foreach(var fault in new[]{"closed","syn","foreign","wrongListener","wrongPeer","crossed","duplicate","ambiguous","twoListeners"})
            Assert.False(Table(six,fault).Matches(Game,Server,Port)>0,fault);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void UdpHasNoRemoteAndMissingTableIsNotZero(bool six){
        int width=six?28:12;
        byte[] b=new byte[4+width*2];
        b[0]=2;
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(width),Game);
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(width*2),Other);
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(width-4),Port);
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2*width-4),Port);
        var u=GameSocketTable.Parse(b,six,true,Selected,Port);
        var s=GameProbe.Summarize(1,Game,"selected","running",Port,Server,null,null,six?null:u,six?u:null);
        Assert.Equal(1,u.Count(Other));
        Assert.Equal(1,(six?s.Ipv6:s.Ipv4).UdpBindings);
        Assert.Null((six?s.Ipv4:s.Ipv6).UdpBindings);
        Assert.Null(s.Ipv4.TcpEstablished);
        Assert.Null(s.Ipv6.EntryConnections);
        Assert.Equal("unknown",s.ProxyEvidence);
        Assert.Equal("unknown",s.UdpRemote);
        Assert.Equal("unknown",s.Uu);
        Assert.Throws<InvalidDataException>(()=>GameSocketTable.Parse(b[..^1],six,true,Selected,Port));
    }

    [Theory]
    [InlineData("launcher")]
    [InlineData("updater")]
    [InlineData("steam")]
    [InlineData("ai")]
    [InlineData("proxy")]
    [InlineData("uu")]
    [InlineData("helper")]
    [InlineData("unknown")]
    public void AuxiliarySocketCannotBeReportedAsGameTraffic(string role){
        var r=GameProbe.Summarize(1,Game,role,"running",Port,Server,Table(false),Table(true),null,null);
        Assert.Equal("excluded_role",r.Reason);
        Assert.Equal("unknown",r.ProxyEvidence);
        Assert.Null(r.Ipv4.EntryConnections);
        Assert.Null(r.Ipv6.EntryConnections);
    }

    [Fact]
    public void FirstProcessBindingIsStickyEvenAfterAccessFailureOrExit(){
        var pin=new GamePin(Game);
        Assert.Equal("running",pin.Verify(5));
        Assert.Equal("reused",pin.Verify(6));
        Assert.Equal("reused",pin.Verify(5));
        var ended=new GamePin(Game);
        Assert.Equal("exited",ended.Verify(null,"exited"));
        Assert.Equal("exited",ended.Verify(123));
        var denied=new GamePin(Other);
        Assert.Equal("unavailable",denied.Verify(null));
        Assert.Equal("unavailable",denied.Verify(5));
        Assert.Equal("reused",new GamePin(Game,8).Verify(9));
    }

    [Fact]
    public void ReportExpiresClearsPointersAndNeverEchoesIdentity(){
        var data=GameProbe.Summarize(1,Game,"selected","running",Port,Server,Table(false),Table(true),null,null);
        var report=new GameReport(1,DateTimeOffset.UnixEpoch,"declared",[data]){StartMs=70};
        Assert.Equal("matched",report.At(5069).Instances.Single().ProxyEvidence);
        foreach(var now in new long[]{69,5070,long.MaxValue}){
            var s=report.At(now).Instances.Single();
            Assert.Equal("expired",s.State);
            Assert.Null(s.Ipv4.EntryConnections);
            Assert.Null(s.Ipv6.TcpEstablished);
            Assert.Equal("unknown",s.ProxyEvidence);
        }
        var json=Request.Json(report);
        foreach(var hidden in new[]{"127.0","::1","32419","53219","pid","birth","startMs","user","path","owner","451","452","453"})
            Assert.DoesNotContain(hidden,json,StringComparison.OrdinalIgnoreCase);
        Assert.Equal("expired",JsonSerializer.Deserialize<GameReport>(json,Request.Format)!.At(1).Instances.Single().State);
    }

    [Theory]
    [InlineData("--pid 0")]
    [InlineData("--pid +1")]
    [InlineData("--pid 1 --pid 1:25")]
    [InlineData("--pid 11:bad")]
    [InlineData("--pid 11 --entry 12345")]
    [InlineData("--pid 11 --entry 99999:22:33")]
    [InlineData("--pid 11 --entry 12400:22:33 --known-mihomo")]
    [InlineData("--pid 11 --known-mihomo --known-mihomo")]
    [InlineData("--pid 11 --samples 6")]
    [InlineData("--pid 11 --samples 1 --samples 1")]
    [InlineData("--pid 11 --json --json")]
    [InlineData("--pid 11 --host example.invalid")]
    public void StrictBoundedSelection(string args)=>Assert.False(GameProbe.TryCreate(args.Split(' '),out _,out _));

    [Fact]
    public void EightIndependentTargetsAndNoMore(){
        var ids=Enumerable.Range(1,8).SelectMany(i=>new[]{"--pid",i.ToString()}).ToArray();
        Assert.True(GameProbe.TryCreate([..ids,"--entry","40000:111:88","--samples","5","--json"],out _,out int count));
        Assert.Equal(5,count);
        Assert.False(GameProbe.TryCreate([..ids,"--pid","9"],out _,out _));
    }
}
