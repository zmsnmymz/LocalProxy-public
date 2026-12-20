using System.Text.Json;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text;
using DshProxy.Core;

namespace DshProxy.Runtime;

public enum Fault { None, Write, Timeout, Reject, ReceiptLost, Pac, Notify, PowerLoss, Drift }
public enum Phase { Empty, Planned, Written, Kernel, Pac, Verified, Compensated, Degraded, Recovered, RolledBack }
public sealed record Release(long Sequence = 0, Phase Phase = Phase.Empty, string Plan = "-", string Written = "-",
    string Core = "-", string Pac = "-", string Notice = "-", string Good = "-", string Previous = "-",
    string Failure = "", string Client = "未知")
{
    public bool Aligned => Good != "-" && Good == Written && Good == Core && Good == Pac && Good == Notice;
    public string Summary => $"模拟发布 #{Sequence}   {Phase}  {Failure}\n计划    {Plan}\n写入    {Written}\n" +
        $"内核    {Core}\nPAC     {Pac}\n通知    {Notice}\n客户端缓存    {Client}\n最后可用    {Good}\n上一版    {Previous}";
}

// One offline transport for rehearsals. Component receipts survive coordinator restarts.
// Atomic rename is per file. Neither acknowledgements nor clients form a distributed transaction.
public sealed class Delivery
{
    readonly string root;
    readonly string versions;
    readonly string journal;
    internal Action<string,string> MovePending { get; init; } = Directory.Move;
    public Delivery(string directory)
    {
        root = Path.GetFullPath(directory);
        versions = Path.Combine(root,"versions");
        journal = Path.Combine(root,"journal");
        foreach(var path in new[]{root,versions,journal})
        {
            Directory.CreateDirectory(path);
            if ((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)
                throw new IOException("不接受重解析目录");
        }
    }

    FileStream Acquire() => new(Path.Combine(root,"writer.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
    static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    static void Create(string path, string body)
    {
        var temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        using(var file=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None))
        {
            file.Write(Encoding.UTF8.GetBytes(body));
            file.Flush(true);
        }
        File.Move(temp,path,false);
    }
    string Snapshot(string id)
    {
        if (!Regex.IsMatch(id,@"\A[A-F0-9]{64}\z")) throw new InvalidDataException("非法快照编号");
        return Path.Combine(versions,id);
    }
    static string Identity(string policy,Bundle bundle) => Hash(policy+"\n"+bundle.Version+"\n"+
        string.Join("\n",bundle.Files().Values.Select(Hash)));
    static string SafePolicy(Policy p) => JsonSerializer.Serialize(p, new JsonSerializerOptions(JsonSerializerDefaults.Web)
    { Converters={new System.Text.Json.Serialization.JsonStringEnumConverter()} });
    string Stage(Policy p,Bundle b)
    {
        var json=SafePolicy(p);
        var id=Identity(json,b);
        var dest=Snapshot(id);
        if(!Directory.Exists(dest))
        {
            var temp=Path.Combine(versions,Guid.NewGuid().ToString("N")+".pending");
            Directory.CreateDirectory(temp);
            var files=b.Files();
            files.Add("policy.json",json);
            files.Add("mode",b.Mode.ToString());
            foreach(var f in files) Create(Path.Combine(temp,f.Key),f.Value);
            RenamePending(temp,dest,files);
        }
        return id;
    }
    sealed class RenameFailure(string reason,int attempts,Exception cause)
        : IOException($"暂存目录改名失败（{reason}，{attempts} 次，0x{cause.HResult:X8}）",cause) { }

    // Only the final no-replace rename may repeat, under the original writer lock.
    void RenamePending(string temp,string dest,Dictionary<string,string> files)
    {
        ReadOnlySpan<int> delays=[20,50,100,200];
        for(int attempt=1;;attempt++)
        {
            try { MovePending(temp,dest); return; }
            catch(Exception ex) when(ex is IOException or UnauthorizedAccessException)
            {
                if(Path.Exists(dest)) throw new RenameFailure("目标已存在",attempt,ex);
                if(!OperatingSystem.IsWindows() || (uint)ex.HResult is not (0x80070005 or 0x80070020 or 0x80070021))
                    throw new RenameFailure("不可重试",attempt,ex);
                if(attempt>delays.Length) throw new RenameFailure("达到重试上限",attempt,ex);

                Thread.Sleep(delays[attempt-1]);
                if(Path.Exists(dest)) throw new RenameFailure("目标已存在",attempt,ex);
                bool intact;
                try { intact=PendingIntact(temp,files); }
                catch(Exception check) when(check is IOException or UnauthorizedAccessException)
                {
                    throw new RenameFailure($"暂存复查失败 0x{check.HResult:X8}",attempt,ex);
                }
                if(!intact) throw new RenameFailure("暂存内容或路径已变",attempt,ex);
            }
        }
    }

    bool PendingIntact(string temp,Dictionary<string,string> files)
    {
        foreach(var dir in new[]{root,versions,temp})
            if((File.GetAttributes(dir)&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=FileAttributes.Directory)
                return false;
        if(Directory.EnumerateFileSystemEntries(temp).Take(files.Count+1).Count()!=files.Count) return false;
        foreach(var (name,text) in files)
        {
            var file=new FileInfo(Path.Combine(temp,name));
            if(!file.Exists || file.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
            var expected=Encoding.UTF8.GetBytes(text);
            using var stream=file.OpenRead();
            if(stream.Length!=expected.Length) return false;
            var actual=new byte[expected.Length];
            stream.ReadExactly(actual);
            if(!actual.AsSpan().SequenceEqual(expected)) return false;
        }
        return true;
    }

    void Validate(string id)
    {
        var dir=Snapshot(id);
        if(!Directory.Exists(dir) || File.GetAttributes(dir).HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidDataException("快照缺失或路径异常");
        string Read(string name)
        {
            var info=new FileInfo(Path.Combine(dir,name));
            if(!info.Exists || info.Length>512000 || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException("快照内容异常");
            return File.ReadAllText(info.FullName);
        }
        var raw=Read("policy.json");
        var p=Policy.Read(raw);
        var mode=Read("mode") switch { "Compatible"=>Mode.Compatible, "Strict"=>Mode.Strict, _=>throw new InvalidDataException() };
        var b=Bundle.Build(p,mode);
        if(Identity(raw,b)!=id || b.Files().Any(f=>Read(f.Key)!=f.Value))
            throw new InvalidDataException("快照与已验证生成物不一致");
        b.Verify(p);
    }

    IEnumerable<string> Events() => Directory.EnumerateFiles(journal,"*.json").OrderDescending(StringComparer.Ordinal);
    static Release ReadEvent(string path)
    {
        var bytes=File.ReadAllText(path);
        var name=Path.GetFileNameWithoutExtension(path);
        var v=JsonSerializer.Deserialize<Release>(bytes) ?? throw new InvalidDataException();
        if(name!=$"{v.Sequence:D12}-{Hash(bytes)}") throw new InvalidDataException("发布记录被编辑");
        return v;
    }
    public Release Inspect()
    {
        var path=Events().FirstOrDefault();
        return path==null ? new Release() : ReadEvent(path);
    }
    Release Append(Release value)
    {
        var next=value with {Sequence=value.Sequence+1};
        var raw=JsonSerializer.Serialize(next);
        if (Inspect().Sequence!=value.Sequence) throw new IOException("版本冲突");
        Create(Path.Combine(journal,$"{next.Sequence:D12}-{Hash(raw)}.json"),raw);
        return Inspect();
    }
    // Each simulated component writes a separate immutable receipt, then the coordinator reads it back.
    string Receipt(string component,string target,long round)
    {
        var path=Path.Combine(root,$"{round:D12}.{component}.{Guid.NewGuid():N}.receipt");
        Create(path,target);
        var actual=File.ReadAllText(path);
        if (actual!=target) throw new InvalidDataException("组件读回不匹配");
        return actual;
    }
    Release Restore(Release prior,string id,Phase phase,string failure)
    {
        if(id=="-") return Append(prior with{Phase=Phase.Degraded,Failure=failure});
        Validate(id);
        var n=prior.Sequence+1;
        var core=Receipt("kernel",id,n);
        var pac=Receipt("pac",id,n);
        var notice=Receipt("notice",id,n);
        return Append(prior with { Phase=phase, Written=id,Core=core,Pac=pac,Notice=notice,Good=id,
            Previous=phase==Phase.RolledBack ? prior.Good : prior.Previous,Failure=failure });
    }

    public Release Publish(Policy policy,Mode mode,long expected,Fault fault=Fault.None,Action? beforeCommit=null)
    {
        using var owner=Acquire();
        var current=Inspect();
        if(current.Sequence!=expected) throw new IOException("存在更新，拒绝覆盖");
        if(current.Phase is Phase.Planned or Phase.Written or Phase.Kernel or Phase.Pac)
            throw new InvalidOperationException("请先恢复未完成的提交");
        var bundle=Bundle.Build(policy,mode);
        var id=Identity(SafePolicy(policy),bundle);
        if(current.Good!="-") Validate(current.Good);
        if(current.Aligned && current.Good==id) return current;
        bundle.Verify(policy);
        var state=Append(current with {Phase=Phase.Planned,Plan=id,Failure=""});
        try
        {
            if(fault==Fault.Write) throw new IOException("模拟写入失败");
            if(Stage(policy,bundle)!=id) throw new InvalidDataException();
            beforeCommit?.Invoke();
            Validate(id);
            if(current.Good!="-") Validate(current.Good);
            state=Append(state with {Phase=Phase.Written,Written=id});
            if(fault is Fault.Reject or Fault.Timeout) throw new IOException();
            var core=Receipt("kernel",id,state.Sequence+1);
            state=Append(state with{Phase=Phase.Kernel,Core=core});
            if(fault==Fault.PowerLoss) return state;
            if(fault is Fault.ReceiptLost or Fault.Pac) throw new IOException();
            state=Append(state with{Phase=Phase.Pac,Pac=Receipt("pac",id,state.Sequence+1)});
            if(fault==Fault.Notify) throw new IOException();
            var notice=Receipt("notice",id,state.Sequence+1);
            Validate(id);
            if(fault==Fault.Drift || state.Core!=id || state.Pac!=id || notice!=id) throw new IOException();
            return Append(state with {Phase=Phase.Verified,Good=id,Previous=current.Good,Notice=notice});
        }
        catch(Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            var reason=ex is RenameFailure ? ex.Message : fault==Fault.None ? "冲突或校验失败" : fault.ToString();
            return Restore(state,current.Good,Phase.Compensated,reason);
        }
    }
    public Release Recover(bool rollback=false)
    {
        using var owner=Acquire();
        var current=Inspect();
        if(rollback && current.Previous=="-") throw new InvalidOperationException("无上一版");
        var candidates = rollback ? new[]{current.Previous} : Events().Select(ReadEvent).Select(e=>e.Good).Where(x=>x!="-").Distinct();
        foreach(var id in candidates)
        {
            try {Validate(id);}
            catch(Exception e) when(e is InvalidDataException or IOException or JsonException or UnauthorizedAccessException){continue;}
            return Restore(current,id,rollback ? Phase.RolledBack : Phase.Recovered,"");
        }
        return Append(current with{Phase=Phase.Degraded,Failure="无完整可信快照",Good="-",Previous="-"});
    }
}
public static class Drill
{
    public static string Run(Policy p)
    {
        var folder=Path.Combine(AppContext.BaseDirectory,"rehearsals",Guid.NewGuid().ToString("N"));
        var engine=new Delivery(folder);
        var a=engine.Publish(p,Mode.Compatible,0);
        var b=engine.Publish(p,Mode.Strict,a.Sequence,Fault.ReceiptLost);
        var c=engine.Publish(p,Mode.Strict,b.Sequence,Fault.PowerLoss);
        var d=new Delivery(folder).Recover();
        var e=engine.Publish(p,Mode.Strict,d.Sequence);
        var f=engine.Recover(true);
        if(!f.Aligned || f.Good!=a.Good || b.Phase!=Phase.Compensated || c.Phase!=Phase.Kernel ||
           d.Good!=a.Good || e.Phase!=Phase.Verified) throw new InvalidDataException("恢复检查失败");
        return "隔离演练通过   兼容 → 回执丢失并补偿 → 模拟崩溃 → 重建 → 严格 → 回滚\n"+f.Summary;
    }
}
