using System.Security.Cryptography;

namespace DshProxy.Runtime;

public sealed partial class LocalStore
{
    // The DPAPI-protected seal is the commit point. A staged image is never
    // recoverable on its own. Neither timestamps nor "highest file wins".
    sealed record Seal(int Schema,int Head,string Index,string? Revision);
    const string Primary="index.bin",Backup="index.safe",Stage="index.next",Prepared="profile.next",Anchor="index.seal",Journal="pending.bin";
    readonly bool legacy;
    Seal? accepted;
    string? owned,pendingHash;
    bool completed;
    static string Digest(byte[] bytes)=>Convert.ToHexString(SHA256.HashData(bytes));
    byte[] Bytes(string name){
        var path=FileAt(name);
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length is <1 or >4194304)throw new InvalidDataException();
        var b=new byte[(int)file.Length];file.ReadExactly(b);return b;
    }
    bool Exists(string name){
        try{_ = File.GetAttributes(FileAt(name));return true;}
        catch(FileNotFoundException){return false;}
    }
    string? RevisionHash(int head)=>head==0?null:Digest(Bytes(Rev(head)));
    // Only a sealed revision receives a numbered file. A newer one rules
    // out an old primary + mirror + seal, even if all three agree.
    bool Newer(int head)=>Directory.EnumerateFiles(directory,"rev-*.bin").Any(f=>
        int.TryParse(Path.GetFileNameWithoutExtension(f).AsSpan(4),out int v)&&v>head);
    HistoryIndex Decode(byte[] data,Seal? stamp){
        if(stamp!=null&&(stamp.Schema!=1||stamp.Index!=Digest(data)))throw new InvalidDataException();
        var b=Unpack<HistoryIndex>(data);
        if(b.Schema!=1||b.Head<0||stamp!=null&&stamp.Head!=b.Head||b.Vault.Count>32||b.Recent.Length>32||
           b.Versions.Length>8||b.Versions.Any(x=>x<=0)||b.Versions.Distinct().Count()!=b.Versions.Length||
           !b.Versions.SequenceEqual(b.Versions.OrderDescending())||b.Versions.FirstOrDefault()!=b.Head||
           b.Recent.Any(x=>!Request.IsId(x.Operation)))throw new InvalidDataException();
        return b;
    }
    void Load(){
        State="ok";Interrupted=null;Missing=0;Profile=new(0,[],null,null,0,[]);Items=[];Book=Empty;
        accepted=null;owned=null;pendingHash=null;completed=false;
        try{
            if(Exists(Primary)){
                if(!legacy)accepted=Read<Seal>(Anchor);
                Book=Decode(Bytes(Primary),accepted);
                if(!legacy&&Newer(Book.Head))throw new InvalidDataException();
            }else if(Exists(Anchor)||Exists(Backup)||Exists(Stage)||Directory.EnumerateFiles(directory,"rev-*.bin").Any())
                throw new InvalidDataException();
        }catch{Book=Empty;accepted=null;State="index_damaged";return;}
        if(Book.Head>0){
            try{
                if(accepted!=null&&accepted.Revision!=RevisionHash(Book.Head))throw new InvalidDataException();
                Profile=ReadProfile(Book.Head);Items=Resolve(Profile);Missing=Profile.Slots.Length-Items.Count;
                if(!legacy&&Profile.Port!=0&&Profile.Slots.Length!=0)_=DecodeKey(Book);
                if(Missing>0)State="key_missing";
            }catch{State="revision_damaged";}
        }
        try{
            if(!Exists(Journal))return;
            var raw=JournalBytes();pendingHash=Digest(raw);
            var e=Unpack<AuditEntry>(raw);
            if(e.Code!="pending"||!Request.IsId(e.Operation))throw new InvalidDataException();
            completed=Book.Recent.Any(x=>x.Operation==e.Operation);
            if(!completed){Interrupted=e.Operation;if(!Blocked)State="interrupted";}
        }catch{if(!Blocked)State="journal_damaged";}
    }
    byte[] JournalBytes(){
        var info=new FileInfo(FileAt(Journal));
        return info.Length==0?[]:Bytes(Journal);
    }
    void CheckJournal(){
        if((Exists(Journal)?Digest(JournalBytes()):null)!=pendingHash)throw new IOException();
    }
    void Preflight(string? id,bool repair=false){
        if(legacy||owned!=null&&id!=owned)throw new InvalidOperationException();
        if(Newer(Book.Head))throw new InvalidDataException();
        if(accepted!=null){
            if(accepted!=Read<Seal>(Anchor)||Digest(Bytes(Primary))!=accepted.Index||
               !repair&&RevisionHash(Book.Head)!=accepted.Revision)throw new InvalidDataException();
            // Fail before staging when a reader holds the index without write sharing.
            using var proof=File.OpenHandle(FileAt(Primary),FileMode.Open,FileAccess.ReadWrite,FileShare.Read|FileShare.Delete);
        }else if(Exists(Primary)||Exists(Anchor)||Exists(Backup)||Exists(Stage)||Directory.EnumerateFiles(directory,"rev-*.bin").Any())
            throw new IOException();
        CheckJournal();
        if(completed){Finish();if(pendingHash!=null)throw new IOException();}
        if(pendingHash!=null&&owned==null&&!repair)throw new InvalidOperationException();
    }
    public void Abandon(string operation){
        if(owned!=operation||pendingHash==null)return;
        Interrupted=operation;owned=null;
        if(State=="ok")State="interrupted";
    }
    void Finish(){
        try{
            if(pendingHash!=null){CheckJournal();File.Delete(FileAt(Journal));}
            pendingHash=null;completed=false;
        }catch{State="journal_damaged";}
        owned=null;
    }
    void Publish(HistoryIndex next,StaticProfile? profile=null){
        var data=Pack(next);
        var revision=profile==null?null:Pack(profile);
        var stamp=new Seal(1,next.Head,Digest(data),revision==null?RevisionHash(next.Head):Digest(revision));
        if(revision!=null)Put(Prepared,revision);
        Put(Stage,data);
        try{
            CheckJournal();
            if(Newer(Book.Head))throw new InvalidDataException();
            if(accepted!=null&&(accepted!=Read<Seal>(Anchor)||Digest(Bytes(Primary))!=accepted.Index))
                throw new InvalidDataException();
            if(accepted==null&&(Exists(Primary)||Exists(Anchor)))throw new IOException();
            if(Digest(Bytes(Stage))!=stamp.Index||revision!=null&&Digest(Bytes(Prepared))!=stamp.Revision)
                throw new IOException();
            Write(Anchor,stamp);
            accepted=stamp;
            if(revision!=null)File.Move(FileAt(Prepared),FileAt(Rev(next.Head)),false);
            Put(Primary,data);
            File.Move(FileAt(Stage),FileAt(Backup),true);
        }catch{
            // The seal may already have advanced. Never emit a second outcome here.
            State="index_damaged";throw;
        }
    }
    int RestoreIndex(){
        if(legacy)throw new InvalidOperationException();
        var seal=Read<Seal>(Anchor);
        if(seal.Head<1||Newer(seal.Head))throw new InvalidDataException();
        bool promote=!Exists(Rev(seal.Head));
        string profileName=promote?Prepared:Rev(seal.Head);
        var rev=Bytes(profileName);
        if(Digest(rev)!=seal.Revision)throw new InvalidDataException();
        byte[]? candidate=null;
        bool primaryGood=false;
        if(Exists(Primary)){
            // Sharing violations must remain errors; never overwrite an unreadable file.
            using(File.OpenHandle(FileAt(Primary),FileMode.Open,FileAccess.ReadWrite,FileShare.Read|FileShare.Delete)){}
            try{
                var primary=Bytes(Primary);
                if(Digest(primary)==seal.Index){candidate=primary;primaryGood=true;}
            }catch(InvalidDataException){}
        }
        foreach(var name in new[]{Backup,Stage}){
            if(candidate!=null)break;
            try{var bytes=Bytes(name);if(Digest(bytes)==seal.Index)candidate=bytes;}
            catch(Exception e) when(e is IOException or InvalidDataException){}
        }
        if(candidate==null)throw new InvalidDataException();
        var book=Decode(candidate,seal);
        // Resolve every live reference before replacing any file.
        var original=Book;
        try{
            Book=book;
            var p=ValidateProfile(book.Head,Unpack<StaticProfile>(rev));
            if(Resolve(p).Count!=p.Slots.Length||book.Vault.Count!=p.Slots.Length)throw new InvalidDataException();
            if(p.Port!=0&&p.Slots.Length!=0)_=DecodeKey(book);
        }finally{Book=original;}
        if(Read<Seal>(Anchor)!=seal||Digest(Bytes(profileName))!=seal.Revision||Newer(seal.Head))
            throw new InvalidDataException();
        if(promote)File.Move(FileAt(Prepared),FileAt(Rev(seal.Head)),false);
        if(!primaryGood)Put(Primary,candidate);
        Put(Backup,candidate);
        if(Exists(Stage)&&Digest(Bytes(Stage))==seal.Index)File.Delete(FileAt(Stage));
        Load();
        if(Book.Head!=seal.Head||State!="ok")throw new InvalidDataException();
        return Book.Head;
    }
}
