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
    Dictionary<string,byte[]> Vault,AuditEntry[] Recent,byte[]? EntryKey=null);
public sealed record LocalNode(string Id,string Key,bool Dedicated,bool Remember,PersonalNode Value){
    public NodeSlot Slot=>new(Id,Key,Dedicated);
    public override string ToString()=>Id;
}
[SupportedOSPlatform("windows")]
public sealed partial class LocalStore:IDisposable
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
    public static string Home(bool lab)=>lab?Path.Combine(AppContext.BaseDirectory,".lab-v100"):
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"DshProxy","V2-100");
    string FileAt(string name){
        var path=Path.Combine(directory,name);
        if(File.Exists(path)&&File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        return path;
    }
    readonly bool isolated;
    public LocalStore(bool lab):this(lab,false){}
    LocalStore(bool lab,bool previous,bool seven=false,bool nineteen=false){
        if(seven&&(!lab||!previous)||nineteen&&(!previous||seven))throw new InvalidOperationException();
        // Previous stores are opened exclusively and read-only. Unlike 0.6/0.7
        // the 0.19 snapshot must pass the modern seal and entry-key checks.
        isolated=lab;legacy=previous&&!nineteen;
        var path=nineteen?(lab?Path.Combine(AppContext.BaseDirectory,".legacy-v19"):
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"DshProxy","V2-19")):
            previous?(lab?Path.Combine(AppContext.BaseDirectory,seven?".legacy-v07":".legacy-v06"):
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"DshProxy","V2")):Home(lab);
        directory=Path.GetFullPath(path);
        if(directory.StartsWith(@"\\")||new DriveInfo(Path.GetPathRoot(directory)!).DriveType!=DriveType.Fixed)throw new IOException();
        for(string? p=directory;p!=null;p=Path.GetDirectoryName(p))
            if(Directory.Exists(p)&&File.GetAttributes(p).HasFlag(FileAttributes.ReparsePoint))throw new IOException();
        if(!previous)Directory.CreateDirectory(directory);
        writer=new FileStream(FileAt("writer.lock"),previous?FileMode.Open:FileMode.OpenOrCreate,previous?FileAccess.Read:FileAccess.ReadWrite,FileShare.None);
        Load();
    }
    public bool Blocked=>State is not ("ok" or "key_missing");
    T Read<T>(string name){
        var path=FileAt(name);
        if(new FileInfo(path).Length is <1 or >4194304)throw new InvalidDataException();
        return Unpack<T>(File.ReadAllBytes(path));
    }
    void Write<T>(string name,T value)=>Put(name,Pack(value));
    void Put(string name,byte[] bytes,bool replace=true){
        var dest=FileAt(name);string part=FileAt("part-"+Request.Id());
        bool own=false;
        try{
            using(var file=new FileStream(part,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                own=true;file.Write(bytes);file.Flush(true);
            }
            File.Move(part,dest,replace);own=false;
        }finally{if(own)File.Delete(part);}
    }
    static string Rev(int n)=>"rev-"+n+".bin";
    public StaticProfile ReadProfile(int n){
        if(!Book.Versions.Contains(n))throw new InvalidDataException();
        return ValidateProfile(n,Read<StaticProfile>(Rev(n)));
    }
    static StaticProfile ValidateProfile(int n,StaticProfile p){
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
        if(Blocked||legacy||owned!=null||!Request.IsId(id)||Book.Recent.Any(x=>x.Operation==id))throw new InvalidOperationException();
        Preflight(null);
        var bytes=Pack(new AuditEntry(id,"pending",Book.Head,DateTimeOffset.UtcNow));
        Put("pending.bin",bytes,false);
        owned=id;pendingHash=Digest(bytes);
    }
    public void Outcome(string id,string code,bool verified=false){
        if(Blocked||owned!=id||owned==null)throw new InvalidOperationException();
        Preflight(id);
        var next=Book with{LastVerified=verified?Book.Head:Book.LastVerified,Recent=Log(id,code,Book.Head)};
        Publish(next);Book=next;Finish();
    }
    AuditEntry[] Log(string id,string code,int v)=>new[]{new AuditEntry(id,code,v,DateTimeOffset.UtcNow)}.Concat(Book.Recent).Take(32).ToArray();
    public int Commit(int expected,IReadOnlyList<LocalNode> nodes,string? general,string? dedicated,int port,
        Block[] rules,string id,bool verified=false,bool repair=false,bool rotate=false){
        if(repair)throw new InvalidOperationException();
        return CommitCore(expected,nodes,general,dedicated,port,rules,id,verified,false,rotate);
    }
    int CommitCore(int expected,IReadOnlyList<LocalNode> nodes,string? general,string? dedicated,int port,
        Block[] rules,string id,bool verified,bool repair,bool rotate=false){
        if(legacy||!Request.IsId(id)||State=="index_damaged"||Book.Head!=expected||Blocked&&!repair||nodes.Count>32||!ValidPort(port)||rules.Length>64)throw new InvalidOperationException();
        Preflight(id,repair);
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
        // Only the current sealed snapshot holds an application key. Static rollback
        // files cannot restore a revoked key, even if an earlier port is selected.
        byte[]? appKey=null;
        if(port!=0&&saved.Count!=0){
            bool keep=!rotate&&Profile.Port==port&&Book.EntryKey!=null&&saved.Any(n=>Profile.Slots.Any(x=>x.Id==n.Id));
            appKey=keep?Book.EntryKey:Pack(Convert.ToHexString(RandomNumberGenerator.GetBytes(18)));
        }
        var index=new HistoryIndex(1,version,retained,retained.Any(x=>x==last)?last:null,keys,Log(id,repair?"restored":"committed",version),appKey);
        Publish(index,profile);
        var old=Book;
        Book=index;Items=saved;Profile=profile;Missing=0;State="ok";Interrupted=null;Finish();
        foreach(int removed in old.Versions.Except(retained))try{File.Delete(FileAt(Rev(removed)));}catch{}
        return version;
    }
    public string? EntryCredential(int port){
        if(Blocked||Profile.Port!=port)throw new InvalidOperationException();
        if(port==0||Profile.Slots.Length==0)return null;
        return DecodeKey(Book);
    }
    static string DecodeKey(HistoryIndex book){
        string value=Unpack<string>(book.EntryKey??throw new InvalidDataException());
        if(value.Length!=36||!value.All(char.IsAsciiHexDigit))throw new InvalidDataException();
        return value;
    }
    public void ImportSevenLab(ExplicitPolicy policy){
        if(!isolated||legacy||!policy.Test||Book.Head!=0||State!="ok"||Exists(Primary))throw new InvalidOperationException();
        using var source=new LocalStore(true,true,true);
        var p=source.Profile;
        if(source.State!="ok"||source.Items.Count==0||source.Items.Count!=p.Slots.Length||
           source.Items.Select(x=>x.Value.Variant()).Distinct().Count()!=source.Items.Count||
           source.Items.Any(x=>!Request.IsId(x.Id))||p.Rules.Any(b=>!policy.Accept(b))||
           p.General!=null&&!p.Slots.Any(x=>x.Id==p.General&&!x.Dedicated)||
           p.Dedicated!=null&&!p.Slots.Any(x=>x.Id==p.Dedicated&&x.Dedicated))throw new InvalidDataException();
        Commit(0,source.Items.Select(x=>x with{Key=Request.Id()}).ToArray(),p.General,p.Dedicated,p.Port,p.Rules,Request.Id());
    }
    public void ImportNineteen(ExplicitPolicy policy){
        if(legacy||isolated!=policy.Test||State!="ok"||Book.Head!=0||owned!=null||
           Directory.EnumerateFileSystemEntries(directory).Any(f=>Path.GetFileName(f)!="writer.lock"))
            throw new InvalidOperationException();
        using var source=new LocalStore(isolated,true,nineteen:true);
        var p=source.Profile;
        var items=source.Items;
        if(source.State!="ok"||source.accepted==null||p.Version<1||source.Book.Head!=p.Version||
           source.Exists(Journal)||source.Exists(Stage)||source.Exists(Prepared)||
           items.Count!=p.Slots.Length||items.Count!=source.Book.Vault.Count||
           items.Any(x=>!Request.IsId(x.Id)||!Request.IsId(x.Key))||
           items.Select(x=>x.Key).Distinct().Count()!=items.Count||
           items.Select(x=>x.Value.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count()!=items.Count||
           items.Select(x=>x.Value.Variant()).Distinct().Count()!=items.Count||
           p.Rules.Any(b=>!policy.Accept(b))||
           (p.General==null?items.Any(x=>!x.Dedicated):!items.Any(x=>!x.Dedicated&&x.Id==p.General))||
           (p.Dedicated==null?items.Any(x=>x.Dedicated):!items.Any(x=>x.Dedicated&&x.Id==p.Dedicated)))
            throw new InvalidDataException();
        // Keep the current committed files pinned while rechecking their digests.
        // Never promote a pending write or consult an earlier revision.
        FileStream Hold(string name)=>File.OpenRead(source.FileAt(name));
        using var seal=Hold(Anchor);
        using var index=Hold(Primary);
        using var mirror=Hold(Backup);
        using var current=Hold(Rev(p.Version));
        if(source.Read<Seal>(Anchor)!=source.accepted||source.accepted.Index!=Digest(source.Bytes(Primary))||
           source.accepted.Index!=Digest(source.Bytes(Backup))||source.accepted.Revision!=source.RevisionHash(p.Version)||
           source.Newer(p.Version)||source.Exists(Journal)||source.Exists(Stage)||source.Exists(Prepared))
            throw new InvalidDataException();
        Commit(0,items.Select(x=>x with{Key=Request.Id()}).ToArray(),p.General,p.Dedicated,p.Port,p.Rules,Request.Id(),rotate:true);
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
        if(State=="index_damaged")return RestoreIndex();
        var order=Available();
        int chosen=State=="ok" && Book.LastVerified is int stable && stable!=Book.Head && order.Contains(stable)
            ?stable:order.FirstOrDefault(v=>v!=Book.Head||State!="ok");
        if(chosen==0)throw new InvalidDataException();
        var p=ReadProfile(chosen);
        var nodes=Resolve(p);
        if(nodes.Count!=p.Slots.Length)throw new InvalidDataException();
        return CommitCore(Book.Head,nodes,p.General,p.Dedicated,p.Port,p.Rules,Request.Id(),false,true);
    }
    public void Dispose()=>writer.Dispose();
}
