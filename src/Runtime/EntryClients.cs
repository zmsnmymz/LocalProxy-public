namespace DshProxy.Runtime;

// Input is the session's own authenticated CONNECT peer ports. Neither the role
// nor a failure to identify a client grants, denies, or redirects anything.
public sealed record EntryClients(int UuHints,int GameHints,int OtherApps,int Unknown)
{
    public static EntryClients? Read(int port,int[] peers){
        if(peers.Length==0)return new(0,0,0,0);
        if(peers.Length>96||peers.Distinct().Count()!=peers.Length)return null;
        var none=new HashSet<int>();
        var a=GameSocketTable.Read(false,false,none,port);
        if(a==null)return null;
        int owner=Environment.ProcessId;
        Dictionary<int,GamePin> external=[];
        foreach(int peer in peers){
            int pid=a.PeerOwner(port,peer,owner);
            if(pid<=0||pid==owner||external.ContainsKey(pid))continue;
            var pin=new GamePin(pid);
            pin.Check(true);
            external.Add(pid,pin);
        }
        var b=GameSocketTable.Read(false,false,none,port);
        if(b==null)return null;
        int uu=0,games=0,other=0,missing=0;
        foreach(int peer in peers){
            int pid=a.PeerOwner(port,peer,owner);
            if(pid<=0||pid!=b.PeerOwner(port,peer,owner)){missing++;continue;}
            if(pid==owner)continue; // an in-process client, e.g. a download measurement
            var pin=external[pid];
            string role=pin.Check(false)=="running"?pin.Role:"unknown";
            switch(role){
                case "uu":uu++;break;
                case "game":games++;break;
                case "unknown":missing++;break;
                default:other++;break;
            }
        }
        return new(uu,games,other,missing);
    }
}
