using DshProxy.Core;
using DshProxy.Runtime;
using Xunit;
using Xunit.Abstractions;

namespace DshProxy.Specs;

public sealed class StageRenameTests(ITestOutputHelper output)
{
    readonly string dir=Path.Combine(AppContext.BaseDirectory,"lab-"+Guid.NewGuid().ToString("N"));
    readonly Policy policy=Samples.Load();
    const int Denied=unchecked((int)0x80070005);
    string Versions => Path.Combine(dir,"versions");

    void CheckDegraded(Release result,string reason,int attempts,int hr)
    {
        Assert.Equal(Phase.Degraded,result.Phase);
        Assert.False(result.Aligned);
        Assert.Equal("-",result.Good);
        Assert.Equal("-",result.Written);
        Assert.Equal(result,new Delivery(dir).Inspect());
        Assert.Contains(reason,result.Failure);
        Assert.Contains($"{attempts} 次，0x{hr:X8}",result.Failure);
        Assert.DoesNotContain("private",result.Failure);
        Assert.DoesNotContain(dir,result.Failure);
        Assert.Single(Directory.GetDirectories(Versions,"*.pending"));
        Assert.Empty(Directory.GetFiles(dir,"*.receipt"));
        output.WriteLine(result.Failure);
    }

    [Fact]
    public void OpenChildBlocksRealWindowsRenameThenSameSnapshotCommitsOnce()
    {
        if(!OperatingSystem.IsWindows()) return;
        int calls=0;
        string? pending=null;
        var writer=new Delivery(dir) { MovePending=(from,to)=>{
            if(++calls==1)
            {
                pending=from;
                using var held=File.OpenRead(Path.Combine(from,"mode"));
                try { Directory.Move(from,to); }
                catch(IOException e) { output.WriteLine($"Directory.Move 0x{e.HResult:X8}"); throw; }
            }
            else
            {
                Assert.Equal(pending,from);
                Assert.Throws<IOException>(()=>new Delivery(dir).Publish(policy,Mode.Compatible,0));
                Directory.Move(from,to);
            }
        }};
        var result=writer.Publish(policy,Mode.Compatible,0);
        output.WriteLine($"attempts={calls}, phase={result.Phase}");
        Assert.InRange(calls,2,5);
        Assert.Equal(Phase.Verified,result.Phase);
        Assert.True(result.Aligned);
        Assert.Empty(result.Failure);
        Assert.Equal(5,result.Sequence);
        Assert.Equal(3,Directory.GetFiles(dir,"*.receipt").Length);
        Assert.Empty(Directory.GetDirectories(Versions,"*.pending"));
        Assert.Equal(result,new Delivery(dir).Publish(policy,Mode.Compatible,result.Sequence));
    }

    [Theory]
    [InlineData(0x80070020u)]
    [InlineData(0x80070021u)]
    public void SharingOrLockViolationCanClear(uint code)
    {
        if(!OperatingSystem.IsWindows()) return;
        int calls=0;
        var writer=new Delivery(dir) { MovePending=(from,to)=>{
            if(++calls<=2) throw new IOException("private",unchecked((int)code));
            Directory.Move(from,to);
        }};
        var result=writer.Publish(policy,Mode.Compatible,0);
        Assert.InRange(calls,3,5);
        Assert.Equal(Phase.Verified,result.Phase);
        Assert.True(result.Aligned);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PersistentDenialStopsAndKeepsOriginalState(bool existing)
    {
        if(!OperatingSystem.IsWindows()) return;
        var prior=existing ? new Delivery(dir).Publish(policy,Mode.Compatible,0) : new Release();
        int calls=0;
        var writer=new Delivery(dir) { MovePending=(_,_)=>{
            calls++;
            throw new UnauthorizedAccessException("private");
        }};
        var result=writer.Publish(policy,Mode.Strict,prior.Sequence);
        Assert.Equal(5,calls);
        Assert.False(Path.Exists(Path.Combine(Versions,result.Plan)));
        var pending=Assert.Single(Directory.GetDirectories(Versions,"*.pending"));
        Assert.Equal(5,Directory.GetFiles(pending).Length);
        Assert.Equal("Strict",File.ReadAllText(Path.Combine(pending,"mode")));
        if(!existing) CheckDegraded(result,"达到重试上限",5,Denied);
        else
        {
            Assert.Equal(Phase.Verified,prior.Phase);
            Assert.Equal(Phase.Compensated,result.Phase);
            Assert.Equal(prior.Good,result.Good);
            Assert.True(result.Aligned);
            Assert.Contains("5 次，0x80070005",result.Failure);
            Assert.Equal(result,new Delivery(dir).Inspect());
        }
    }

    [Fact]
    public void OtherIoFailsImmediately()
    {
        const int full=unchecked((int)0x80070070);
        int calls=0;
        var writer=new Delivery(dir) { MovePending=(_,_)=>{
            calls++;
            throw new IOException("private",full);
        }};
        CheckDegraded(writer.Publish(policy,Mode.Strict,0),"不可重试",1,full);
        Assert.Equal(1,calls);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ConcurrentDestinationIsNeverReplacedOrAdopted(bool directory)
    {
        int calls=0;
        var writer=new Delivery(dir) { MovePending=(_,to)=>{
            calls++;
            if(directory) Directory.CreateDirectory(to);
            File.WriteAllText(directory ? Path.Combine(to,"owner") : to,"foreign");
            throw new IOException("private",Denied);
        }};
        var result=writer.Publish(policy,Mode.Strict,0);
        CheckDegraded(result,"目标已存在",1,Denied);
        Assert.Equal(1,calls);
        var dest=Path.Combine(Versions,result.Plan);
        Assert.Equal("foreign",File.ReadAllText(directory ? Path.Combine(dest,"owner") : dest));
    }

    [Theory]
    [InlineData("mode")]
    [InlineData("policy.json")]
    [InlineData("desktop.pac")]
    [InlineData("extra")]
    public void ChangedPendingIsRetainedAndNeverPromoted(string name)
    {
        if(!OperatingSystem.IsWindows()) return;
        int calls=0;
        var writer=new Delivery(dir) { MovePending=(from,_)=>{
            calls++;
            var path=Path.Combine(from,name);
            if(name=="desktop.pac") File.Delete(path);
            else if(name=="extra") File.WriteAllText(path,"foreign");
            else
            {
                var bytes=File.ReadAllBytes(path);
                bytes[0]^=1;
                File.WriteAllBytes(path,bytes);
            }
            throw new IOException("private",Denied);
        }};
        var result=writer.Publish(policy,Mode.Strict,0);
        CheckDegraded(result,"暂存内容或路径已变",1,Denied);
        Assert.Equal(1,calls);
        Assert.False(Path.Exists(Path.Combine(Versions,result.Plan)));
        var pending=Assert.Single(Directory.GetDirectories(Versions,"*.pending"));
        Assert.Equal(name!="desktop.pac",File.Exists(Path.Combine(pending,name)));
    }
}
