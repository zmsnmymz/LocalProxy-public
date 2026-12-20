using System.Buffers.Binary;
using System.Net;
using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;
public sealed class EntryClientsTests
{
    const int Server=11,Peer=22,Gate=31001,Client=54002;
    [Theory]
    [InlineData("complete",Peer)]
    [InlineData("foreign",0)]
    [InlineData("wildcard",0)]
    [InlineData("wrong-listener",0)]
    [InlineData("wrong-owner",0)]
    [InlineData("closing",0)]
    [InlineData("ambiguous",0)]
    [InlineData("missing-reverse",0)]
    [InlineData("wrong-port",0)]
    [InlineData("duplicate-listener",0)]
    public void ExternalAttributionRequiresBoundGateAndExactPeer(string mode,int expected){
        byte[] data=new byte[100];
        int count=0;
        void Add(int pid,int local,int remote,int state=5){
            var r=data.AsSpan(4+count++*24,24);
            BinaryPrimitives.WriteInt32LittleEndian(r,state);
            (mode=="wildcard"&&state==2?IPAddress.Any:IPAddress.Loopback).GetAddressBytes().CopyTo(r[4..]);
            BinaryPrimitives.WriteUInt16BigEndian(r[8..],(ushort)local);
            (mode=="foreign"&&pid==Peer?IPAddress.Parse("192.0.2.1"):IPAddress.Loopback).GetAddressBytes().CopyTo(r[12..]);
            BinaryPrimitives.WriteUInt16BigEndian(r[16..],(ushort)remote);
            BinaryPrimitives.WriteInt32LittleEndian(r[20..],pid);
        }
        Add(mode=="wrong-listener"?53:Server,Gate,0,2);
        Add(Peer,Client,Gate,mode=="closing"?8:5);
        if(mode!="missing-reverse")Add(mode=="wrong-owner"?32:Server,Gate,mode=="wrong-port"?Client+1:Client);
        if(mode=="ambiguous")Add(66,Client,Gate);
        if(mode=="duplicate-listener")Add(88,Gate,0,2);
        BinaryPrimitives.WriteInt32LittleEndian(data,count);
        var t=GameSocketTable.Parse(data,false,false,new HashSet<int>(),Gate);
        Assert.Equal(expected,t.PeerOwner(Gate,Client,Server));
        Assert.Equal(0,t.PeerOwner(Gate,Client+1,Server));
        Assert.Equal(0,t.PeerOwner(Gate,Gate,Server));
        Assert.Equal(0,t.PeerOwner(Gate,Client,0));
    }
    [Fact]
    public void EmptyUnboundedAndAmbiguousInputsDoNotQueryTheHost(){
        Assert.Equal(new EntryClients(0,0,0,0),EntryClients.Read(Gate,[]));
        Assert.Null(EntryClients.Read(Gate,[Client,Client]));
        Assert.Null(EntryClients.Read(Gate,Enumerable.Range(Client,97).ToArray()));
    }
    [Theory]
    [InlineData("Host : play.invalid:443")]
    [InlineData(" Host: play.invalid:443")]
    [InlineData("Proxy-Connection: a\nb")]
    [InlineData("Content-Length: 0\rTransfer-Encoding: chunked")]
    [InlineData("Transfer-Encoding: identity")]
    [InlineData("Content-Length: 1")]
    [InlineData("Host: ")]
    [InlineData("Content-Length: 0")]
    public void RejectsAmbiguousBodyOrAuthority(string extra){
        Assert.False(ExplicitRequest.Valid(["CONNECT play.invalid:443 HTTP/1.1","Host: play.invalid","Content-Length: 0",extra]));
    }
    [Fact]
    public void OnlyTheRequestShapeIsCheckedHere(){
        Assert.True(ExplicitRequest.Valid(["CONNECT 127.0.0.1:33445 HTTP/1.1","Host: 127.0.0.1:33445"]));
        Assert.False(ExplicitRequest.Valid(["CONNECT play.invalid HTTP/1.1","Host: play.invalid"]));
        Assert.False(ExplicitRequest.Valid(["CONNECT play.invalid:444 HTTP/1.1","Host: play.invalid"]));
        Assert.True(ExplicitRequest.Valid(["CONNECT play.invalid:443 HTTP/1.1","Host: play.invalid","Content-Length: 0"]));
        Assert.False(ExplicitRequest.Valid([]));
    }
}
