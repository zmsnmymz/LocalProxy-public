using System.Net.Sockets;
using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;

namespace DshProxy.Specs;
public sealed class DownloadTests
{
    [Fact]
    public void CompareKeepsPriorCaps(){
        var pair=DownloadBudget.Pair;
        Assert.Equal(2,pair.Requests);Assert.Equal(2_000_000,pair.Bytes*pair.Requests);
        Assert.Equal(20,pair.Seconds);
    }
    [Theory]
    [InlineData("IPv4",null,1_000_000,20)]
    [InlineData("IPv6","1MB",1_000_000,20)]
    [InlineData("IPv6","20MB",20_000_000,60)]
    [InlineData("IPv4","20MB",20_000_000,60)]
    public void PresetHasOneTarget(string family,string? sample,int bytes,int seconds){
        Assert.Equal(new DownloadBudget(bytes,1,seconds,6),DownloadBudget.Single(family,family,sample));
    }
    [Theory]
    [InlineData(null,"IPv4","1MB")]
    [InlineData("IPv4","IPv6","1MB")]
    [InlineData("IPv6","hostname","20MB")]
    [InlineData("hostname","hostname","20MB")]
    [InlineData("IPv4","IPv4","20000000")]
    [InlineData("IPv6","IPv6","1mb")]
    [InlineData("IPv6","IPv6","")]
    public void NoImplicitFamilyOrBudget(string? family,string actual,string preset){
        Assert.Null(DownloadBudget.Single(family,actual,preset));
    }
    [Theory]
    [InlineData("deadline","total_timeout")]
    [InlineData("no_progress","idle_timeout")]
    [InlineData("user_revoke","cancelled")]
    [InlineData("disconnect","cancelled")]
    [InlineData("shutdown","cancelled")]
    [InlineData("core_exit","proxy_exited")]
    public void KnownCancellationWinsOverNestedSocket(string source,string category){
        var socket=new SocketException((int)SocketError.OperationAborted);
        var ex=new IOException("private-field",new OperationCanceledException("private-value",socket));
        var answer=DownloadFailure.Classify(ex,source,"body");
        Assert.Equal(category,answer.Category);Assert.Equal(source,answer.CancelSource);
        Assert.Equal(socket.NativeErrorCode,answer.SocketError);
        Assert.Equal(socket.SocketErrorCode.ToString(),answer.SocketName);
        Assert.DoesNotContain("private",Request.Json(answer));
    }
    [Fact]
    public void RawSocketErrorNeverProvesDeadline(){
        var e=new SocketException((int)SocketError.ConnectionReset);
        var result=DownloadFailure.Classify(new IOException("private",e),null,"body");
        Assert.Equal("socket_error",result.Category);Assert.Equal(e.NativeErrorCode,result.SocketError);
        Assert.Null(result.CancelSource);
    }
    [Fact]
    public void CancellationWithoutObservedSignalIsUnknown(){
        Assert.Equal("unknown",DownloadFailure.Classify(new TaskCanceledException(),null,"body").Category);
        Assert.Equal("unknown",DownloadFailure.Classify(new IOException(),"not-a-source","headers").Category);
        Assert.Equal("unknown",DownloadFailure.Classify(new EndOfStreamException(),null,"headers").Category);
        Assert.Equal("truncated",DownloadFailure.Classify(new EndOfStreamException(),null,"body").Category);
    }
    [Theory]
    [InlineData("complete",4296366,17000,788.5)]
    [InlineData("truncated",20000000,17000,788.5)]
    [InlineData("complete",20000000,100,100d)]
    [InlineData("complete",20000000,100,null)]
    [InlineData("complete",20000001,100,55d)]
    [InlineData("cancelled",20000000,100,50d)]
    public void InvalidOrPartialHasNoRates(string result,int bytes,double total,double? headers){
        var rates=DownloadBudget.Rates(result,bytes,20_000_000,total,headers);
        Assert.Null(rates.Overall);Assert.Null(rates.Body);
    }
    [Fact]
    public void RatesUseDecimalBitsAndTwoClocks(){
        var rates=DownloadBudget.Rates("complete",20_000_000,20_000_000,20000,4000);
        Assert.Equal(8d,rates.Overall);Assert.Equal(10d,rates.Body);
    }
}
