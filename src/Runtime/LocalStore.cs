using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using DshProxy.Core;

namespace DshProxy.Runtime;

public sealed record NodeSlot(string Id,string Key,bool Dedicated);
public sealed record StaticProfile(int Version,NodeSlot[] Slots,string? General,string? Dedicated,int Port,Block[] Rules);
public sealed record AuditEntry(string Operation,string Code,int Version,DateTimeOffset At);
public sealed record HistoryIndex(int Schema,int Head,int[] Versions,int? LastVerified,
    Dictionary<string,byte[]> Vault,AuditEntry[] Recent);
public sealed record LocalNode(string Id,string Key,bool Dedicated,bool Remember,PersonalNode Value){
    public NodeSlot Slot=>new(Id,Key,Dedicated);
    public override string ToString()=>Id;
}
[SupportedOSPlatform("windows")]
public sealed class LocalStore:IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    struct Blob { public int Length;public IntPtr Data; }
    [DllImport("crypt32.dll",SetLastError=true)] static extern bool CryptProtectData(ref Blob input,IntPtr label,IntPtr entropy,IntPtr reserved,IntPtr prompt,int flags,out Blob output);
    [DllImport("crypt32.dll",SetLastError=true)] static extern bool CryptUnprotectData(ref Blob input,IntPtr label,IntPtr entropy,IntPtr reserved,IntPtr prompt,int flags,out Blob output);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr ptr);
    static byte[] Transform(byte[] bytes,bool protect){
        var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
        var b=new Blob{Length=bytes.Length,Data=pin.AddrOfPinnedObject()};
        Blob result=default;
        try{
            bool ok=protect?CryptProtectData(ref b,0,0,0,0,1,out result):CryptUnprotectData(ref b,0,0,0,0,1,out result);
            if(!ok||result.Length is <1 or >4194304)throw new CryptographicException();
            var output=new byte[result.Length];Marshal.Copy(result.Data,output,0,result.Length);
            if(!protect)Marshal.Copy(new byte[result.Length],0,result.Data,result.Length);
            return output;
        }finally{if(result.Data!=0)LocalFree(result.Data);pin.Free();}
    }
    static byte[] Pack<T>(T item){
        var raw=JsonSerializer.SerializeToUtf8Bytes(item,Request.Format);
        try{return Transform(raw,true);}finally{CryptographicOperations.ZeroMemory(raw);}
    }
    static T Unpack<T>(byte[] content){
        var raw=Transform(content,false);
        try{return JsonSerializer.Deserialize<T>(raw,Request.Format)??throw new InvalidDataException();}
        finally{CryptographicOperations.ZeroMemory(raw);}
    }
    sealed record Secret(string Id,string Key,string Name,string Server,string Port,string Auth,string Sni,string Obfs,string? Fingerprint=null,TransportProfile? Profile=null){
        public override string ToString()=>"protected";
    }
    static HistoryIndex Empty=>new(1,0,[],null,[],[]);
    readonly string directory;
    readonly FileStream writer;
    public HistoryIndex Book{get;private set;}=Empty;
    public string State{get;private set;}="ok";
    public string? Interrupted {get;private set;}
    public int Missing{get;private set;}
    public StaticProfile Profile{get;private set;}=new(0,[],null,null,0,[]);
    public List<LocalNode> Items{get;private set;}=[];
    public static string Home(bool lab)=>lab?Path.Combine(AppContext.BaseDirectory,".lab-v12"):
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"DshProxy","V2-12");
    string FileAt(string name){
        var path=Path.Combine(directory,name);
        if(File.Exists(path)&&File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        return path;
    }
    readonly bool isolated;
    public LocalStore(bool lab):this(lab,false){}
    LocalStore(bool lab,bool previous){
        isolated=lab;
        var path=previous?(lab?Path.Combine(AppContext.BaseDirectory,".legacy-v06"):
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"DshProxy","V2")):Home(lab);
        directory=Path.GetFullPath(path);
        if(directory.StartsWith(@"\\")||new DriveInfo(Path.GetPathRoot(directory)!).DriveType!=DriveType.Fixed)throw new IOException();
        for(string? p=directory;p!=null;p=Path.GetDirectoryName(p))
            if(Directory.Exists(p)&&File.GetAttributes(p).HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        if(!previous)Directory.CreateDirectory(directory);
        writer=new FileStream(FileAt("writer.lock"),previous?FileMode.Open:FileMode.OpenOrCreate,previous?FileAccess.Read:FileAccess.ReadWrite,FileShare.None);
        try{
            if(File.Exists(FileAt("index.bin"))){
                Book=Read<HistoryIndex>("index.bin");
                if(Book.Schema!=1||Book.Head<0||Book.Vault.Count>32||Book.Versions.Length>8||
                   (Book.Head!=0&&Book.Versions.FirstOrDefault()!=Book.Head))throw new InvalidDataException();
            }else if(Directory.EnumerateFiles(directory,"rev-*.bin").Any())throw new InvalidDataException();
        }catch{Book=Empty;State="index_damaged";return;}
        if(Book.Head>0){
            try{Profile=ReadProfile(Book.Head);Items=Resolve(Profile);Missing=Profile.Slots.Length-Items.Count;
                if(Missing>0)State="key_missing";}
            catch{State="revision_damaged";}
        }
        if(File.Exists(FileAt("pending.bin"))){
            try{var e=Read<AuditEntry>("pending.bin");
                if(!Book.Recent.Any(x=>x.Operation==e.Operation)){Interrupted=e.Operation;if(State=="ok")State="interrupted";}
            }catch{if(State=="ok")State="journal_damaged";}
        }
    }
    public bool Blocked=>State is not ("ok" or "key_missing");
    T Read<T>(string name){
        var path=FileAt(name);
        if(new FileInfo(path).Length is <1 or >4194304)throw new InvalidDataException();
        return Unpack<T>(File.ReadAllBytes(path));
    }
    void Write<T>(string name,T value){
        var dest=FileAt(name);
        string part=FileAt("part-"+Request.Id());
        try{
            var bytes=Pack(value);
            using(var file=new FileStream(part,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                file.Write(bytes);file.Flush(true);
            }
            File.Move(part,dest,true);
        }finally{if(File.Exists(part))File.Delete(part);}
    }
    static string Rev(int n)=>"rev-"+n+".bin";
    public StaticProfile ReadProfile(int n){
        if(!Book.Versions.Contains(n))throw new InvalidDataException();
        var p=Read<StaticProfile>(Rev(n));
        if(p.Version!=n||p.Slots.Length>32||p.Slots.Select(x=>x.Id).Distinct().Count()!=p.Slots.Length||
           p.Rules.Length>64||!ValidPort(p.Port))throw new InvalidDataException();
        return p;
    }
    public static bool ValidPort(int n)=>n==0||n is >=20000 and <=65535;
    public List<LocalNode> Resolve(StaticProfile p){
        var result=new List<LocalNode>();
        foreach(var s in p.Slots)try{
            if(!Book.Vault.TryGetValue(s.Key,out var encrypted))continue;
            var d=Unpack<Secret>(encrypted);
            if(s.Id!=d.Id||s.Key!=d.Key)continue;
            result.Add(new(d.Id,d.Key,s.Dedicated,true,PersonalNode.Create(d.Name,d.Server,d.Port,d.Auth,d.Sni,d.Obfs,d.Fingerprint,d.Profile)));
        }catch{ /* Missing identity is never replaced with an older one. */ }
        return result;
    }
    public int[] Available()=>Book.Versions.Where(n=>{
        try{var p=ReadProfile(n);return Resolve(p).Count==p.Slots.Length;}catch{return false;}
    }).ToArray();
    public void Begin(string id){
        if(Blocked||!Request.IsId(id))throw new InvalidOperationException();
        Write("pending.bin",new AuditEntry(id,"pending",Book.Head,DateTimeOffset.UtcNow));
    }
    void End(){try{File.Delete(FileAt("pending.bin"));}catch{ /* The index contains the operation outcome. */ }}
    public void Outcome(string id,string code,bool verified=false){
        var next=Book with{LastVerified=verified?Book.Head:Book.LastVerified,Recent=Log(id,code,Book.Head)};
        Write("index.bin",next);Book=next;End();
    }
    AuditEntry[] Log(string id,string code,int v)=>new[]{new AuditEntry(id,code,v,DateTimeOffset.UtcNow)}.Concat(Book.Recent).Take(32).ToArray();
    public int Commit(int expected,IReadOnlyList<LocalNode> nodes,string? general,string? dedicated,int port,
        Block[] rules,string id,bool verified=false,bool repair=false){
        if(Book.Head!=expected||Blocked&&!repair||nodes.Count>32||!ValidPort(port)||rules.Length>64)throw new InvalidOperationException();
        var saved=nodes.Where(x=>x.Remember).ToList();
        var keys=new Dictionary<string,byte[]>();
        foreach(var n in saved){
            var v=n.Value;
            keys.Add(n.Key,Book.Vault.TryGetValue(n.Key,out var value)?value:
                Pack(new Secret(n.Id,n.Key,v.Name,v.Server,v.Port.ToString(),v.Auth,v.Sni,v.Obfs,v.Fingerprint,v.Profile)));
        }
        int version=checked(Math.Max(Book.Head,Profile.Version)+1);
        while(File.Exists(FileAt(Rev(version))))version=checked(version+1);
        var profile=new StaticProfile(version,saved.Select(x=>x.Slot).ToArray(),
            saved.Any(x=>x.Id==general&&!x.Dedicated)?general:saved.FirstOrDefault(x=>!x.Dedicated)?.Id,
            saved.Any(x=>x.Id==dedicated&&x.Dedicated)?dedicated:saved.FirstOrDefault(x=>x.Dedicated)?.Id,port,rules);
        var retained=Book.Versions.Prepend(version).Take(8).ToArray();
        var last=verified&&profile.General==general&&general!=null?version:Book.LastVerified;
        var index=new HistoryIndex(1,version,retained,retained.Any(x=>x==last)?last:null,keys,Log(id,repair?"restored":"committed",version));
        Write(Rev(version),profile);
        // Only the atomic index replacement publishes the snapshot and its active key set.
        Write("index.bin",index);
        var old=Book;
        Book=index;Items=saved;Profile=profile;Missing=0;State="ok";Interrupted=null;End();
        foreach(int removed in old.Versions.Except(retained))try{File.Delete(FileAt(Rev(removed)));}catch{}
        return version;
    }
    public void ImportPrevious(ExplicitPolicy policy){
        if(Book.Head!=0||State!="ok"||isolated!=policy.Test)throw new InvalidOperationException();
        using var source=new LocalStore(isolated,true);
        if(source.State!="ok"||source.Book.Head<1||source.Items.Any(n=>n.Value.Fingerprint!=null)||source.Profile.Rules.Any(b=>!policy.Accept(b)))
            throw new InvalidDataException();
        var p=source.Profile;
        Commit(0,source.Items.Select(x=>x with{Key=Request.Id()}).ToArray(),p.General,p.Dedicated,p.Port,p.Rules,Request.Id());
    }
    public int Recover(){
        if(State=="index_damaged")throw new InvalidDataException();
        var order=Available();
        int chosen=State=="ok" && Book.LastVerified is int stable && stable!=Book.Head && order.Contains(stable)
            ?stable:order.FirstOrDefault(v=>v!=Book.Head||State!="ok");
        if(chosen==0)throw new InvalidDataException();
        var p=ReadProfile(chosen);
        return Commit(Book.Head,Resolve(p),p.General,p.Dedicated,p.Port,p.Rules,Request.Id(),repair:true);
    }
    public void Dispose()=>writer.Dispose();
}
