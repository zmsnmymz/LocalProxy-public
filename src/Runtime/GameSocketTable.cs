using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;

namespace DshProxy.Runtime;

// Counts never contain endpoint data. The temporary table retains only loopback
// pairs on the selected port and listener ownership, and is discarded after one read.
internal sealed class GameSocketTable
{
    internal readonly record struct End(IPAddress Address,int Port);
    internal readonly record struct Listen(End Local,int Owner);
    readonly List<Listen> listeners=[];
    readonly Dictionary<(End Local,End Peer),int> pairs=[];
    readonly Dictionary<int,int> totals=[];
    internal int Count(int pid)=>totals.GetValueOrDefault(pid);
    internal int PeerOwner(int port,int peer,int owner){
        if(owner<=0||peer==port||listeners.Count!=1||listeners[0].Owner!=owner||
           listeners[0].Local!=new End(IPAddress.Loopback,port))return 0;
        var server=new End(IPAddress.Loopback,port);
        var client=new End(IPAddress.Loopback,peer);
        return pairs.TryGetValue((server,client),out var gate)&&gate==owner&&
            pairs.TryGetValue((client,server),out var pid)&&pid>0?pid:0;
    }
    internal int? Matches(int pid,int owner,int port){
        if(owner<=0||owner==pid||listeners.Count!=1||listeners[0].Owner!=owner||
           listeners[0].Local.Port!=port)return null;
        var address=listeners[0].Local.Address;
        bool any=address.Equals(IPAddress.Any)||address.Equals(IPAddress.IPv6Any);
        int matches=0;
        foreach(var (c,client) in pairs){
            if(client!=pid || c.Peer.Port!=port || c.Local.Port==port ||
               (!any&&!address.Equals(c.Peer.Address)))continue;
            if(pairs.TryGetValue((c.Peer,c.Local),out int peer)&&peer==owner)matches++;
        }
        return matches;
    }

    // Native rows are DWORD-aligned. Addresses and port bytes are in network order.
    static int Dword(ReadOnlySpan<byte> row,int at)=>BinaryPrimitives.ReadInt32LittleEndian(row[at..]);
    static int Port(ReadOnlySpan<byte> row,int at)=>BinaryPrimitives.ReadUInt16BigEndian(row[at..]);
    static IPAddress Address(ReadOnlySpan<byte> row,int at,bool six)=>six?
        new(row.Slice(at,16),BinaryPrimitives.ReadUInt32LittleEndian(row[(at+16)..])):
        new(row.Slice(at,4));
    internal static GameSocketTable Parse(ReadOnlySpan<byte> data,bool six,bool udp,IReadOnlySet<int> selected,int port){
        int width=udp?(six?28:12):(six?56:24);
        if(data.Length<4)throw new InvalidDataException();
        int n=Dword(data,0);
        if(n<0||n>(data.Length-4)/width)throw new InvalidDataException();
        GameSocketTable table=new();
        for(int i=0;i<n;i++){
            var row=data.Slice(4+i*width,width);
            int pid=Dword(row,width-4);
            int local=Port(row,six?20:udp?4:8);
            if(local==0)continue;
            int state=udp?0:Dword(row,six?48:0);
            if((udp||state==5)&&selected.Contains(pid))
                table.totals[pid]=table.Count(pid)+1;
            if(udp||port==0)continue;
            if(state==2 && local==port)
                table.listeners.Add(new(new(Address(row,six?0:4,six),local),pid));
            if(state!=5)continue;
            int remote=Port(row,six?44:16);
            if(local!=port&&remote!=port)continue;
            var a=Address(row,six?0:4,six);
            var b=Address(row,six?24:12,six);
            if(IPAddress.IsLoopback(a)&&IPAddress.IsLoopback(b)){
                var key=(new End(a,local),new End(b,remote));
                if(!table.pairs.TryAdd(key,pid))table.pairs[key]=-1;
            }
        }
        return table;
    }

    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable([Out] byte[]? bytes,ref int size,bool sort,int family,int kind,uint reserved);
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedUdpTable([Out] byte[]? bytes,ref int size,bool sort,int family,int kind,uint reserved);

    internal static GameSocketTable? Read(bool six,bool udp,IReadOnlySet<int> selected,int port){
        int size=0,af=six?23:2;
        uint Get(byte[]? buf)=>udp?GetExtendedUdpTable(buf,ref size,false,af,1,0):
                                   GetExtendedTcpTable(buf,ref size,false,af,5,0);
        if(Get(null)!=122)return null;
        for(int attempt=0;attempt<3&&size is >=4 and <16_777_216;attempt++){
            int cap=size+4096;
            var buffer=ArrayPool<byte>.Shared.Rent(cap);
            try{
                size=cap;
                uint result=Get(buffer);
                if(result==122)continue;
                if(result!=0||size<4||size>cap)return null;
                return Parse(buffer.AsSpan(0,size),six,udp,selected,port);
            }
            catch(InvalidDataException){return null;}
            finally{ArrayPool<byte>.Shared.Return(buffer,true);}
        }
        return null;
    }
}
