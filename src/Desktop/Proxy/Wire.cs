using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Buffers.Binary;
using System.Text;


namespace DshProxy.Desktop.Proxy;

// Loopback helpers. All client connections are checked against the expected process before sending.
internal static class Wire
{
    public static void Require(bool ok){ if(!ok)throw new InvalidDataException(); }
    public static void Allow(int port, int assigned, Func<bool> verified){
        if(port is <20000 or >65535 || assigned!=port || !verified())throw new UnauthorizedAccessException();
    }
    public static TcpListener Listener(int port=0){
        if(port!=0 && port is <20000 or >65535)throw new UnauthorizedAccessException();
        var server=new TcpListener(IPAddress.Loopback,port){ExclusiveAddressUse=true};
        server.Start(16);
        if(((IPEndPoint)server.LocalEndpoint).Port>=20000)return server;
        server.Stop();throw new UnauthorizedAccessException();
    }
    public static int Number(TcpListener listener)=>((IPEndPoint)listener.LocalEndpoint).Port;
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(byte[]? data,ref int size,bool order,int family,int kind,uint reserved);
    public static int Owner(int port,int peer=0){
        if(port<20000)throw new UnauthorizedAccessException();
        int size=0;
        Require(GetExtendedTcpTable(null,ref size,false,2,5,0)==122);
        for(int i=0;i<3 && size is >=4 and <16777216;i++){
            size+=4096;
            var buf=new byte[size];
            uint status=GetExtendedTcpTable(buf,ref size,false,2,5,0);
            if(status==122)continue;
            int count=BitConverter.ToInt32(buf);
            Require(status==0 && count>=0 && count<=(size-4)/24);
            int owner=0;
            for(int row=0;row<count;row++){
                var r=buf.AsSpan(4+24*row,24);
                if(BinaryPrimitives.ReadUInt16BigEndian(r.Slice(8))!=port ||
                   BitConverter.ToInt32(r)!=(peer==0?2:5))continue;
                if(peer!=0 && (BinaryPrimitives.ReadUInt16BigEndian(r.Slice(16))!=peer ||
                    BitConverter.ToUInt32(r.Slice(12))!=0x0100007f))continue;
                if(BitConverter.ToUInt32(r.Slice(4))!=0x0100007f || owner!=0)return -1;
                owner=BitConverter.ToInt32(r.Slice(20));
            }
            return owner;
        }
        throw new InvalidDataException();
    }
    public static async Task<TcpClient> Connect(int assigned,int pid,Func<bool> same,CancellationToken ct){
        Allow(assigned,assigned,()=>same()&&Owner(assigned)==pid);
        var socket=new TcpClient(AddressFamily.InterNetwork){NoDelay=true};
        try{
            await socket.ConnectAsync(IPAddress.Loopback,assigned,ct);
            var peer=((IPEndPoint)socket.Client.LocalEndPoint!).Port;
            Allow(assigned,assigned,()=>same()&&Owner(assigned,peer)==pid);
            return socket;
        }catch{socket.Dispose();throw;}
    }
    public static ValueTask Send(Stream s,string value,CancellationToken ct)=>s.WriteAsync(Encoding.ASCII.GetBytes(value),ct);
    public static async Task<string> Read(Stream s, CancellationToken ct,bool headers=false,Action? firstByte=null){
        byte[] data=new byte[4096];
        for(int n=1;n<=data.Length;n++){
            if(await s.ReadAsync(data.AsMemory(n-1,1),ct)==0)throw new EndOfStreamException();
            if(n==1)firstByte?.Invoke();
            if(data[n-1]==10 && (!headers || (n>=4 && data.AsSpan(n-4,4).SequenceEqual("\r\n\r\n"u8))))
                return Encoding.ASCII.GetString(data,0,n).TrimEnd('\r','\n');
        }
        throw new InvalidDataException();
    }
[DllImport("iphlpapi.dll")]
    static extern uint GetExtendedUdpTable(byte[]? buf, ref int size, bool sort, int family, int kind, uint reserved);
    internal static int Udp6Owner(int port){
        Require(port>=20000);
        int size=0;
        Require(GetExtendedUdpTable(null,ref size,false,23,1,0)==122);
        for(int attempt=0;attempt<3&&size is >=4 and <16777216;attempt++){
            var b=new byte[size+=2048];
            uint rc=GetExtendedUdpTable(b,ref size,false,23,1,0);
            if(rc==122)continue;
            int count=BitConverter.ToInt32(b);Require(rc==0&&count>=0&&count<=(size-4)/28);
            int pid=0;
            for(int i=0;i<count;i++){
                var row=b.AsSpan(4+i*28,28);
                if(BinaryPrimitives.ReadUInt16BigEndian(row[20..])!=port)continue;
                if(pid!=0||!new IPAddress(row[..16]).Equals(IPAddress.IPv6Loopback))return -1;
                pid=BitConverter.ToInt32(row[24..]);
            }
            return pid;
        }
        throw new InvalidDataException();
    }
    internal static int UdpOwner(int port,bool listener=false)
    {
        Require(port >= 20000);
        int size = 0;
        Require(GetExtendedUdpTable(null, ref size, false, 2, 1, 0) == 122);
        for(int attempt=0; attempt<3 && size is >=4 and <16777216; attempt++){
            var b = new byte[size+=2048];
            var rc = GetExtendedUdpTable(b, ref size, false, 2, 1, 0);
            if(rc==122) continue;
            int n = BitConverter.ToInt32(b);
            Require(rc==0 && n>=0 && n<=(size-4)/12);
            int pid=0;
            for(int i=0;i<n;i++){
                var row=b.AsSpan(4+12*i,12);
                if(BinaryPrimitives.ReadUInt16BigEndian(row[4..])!=port)continue;
                uint address=BitConverter.ToUInt32(row);
                if(pid!=0 || (address!=0x0100007f && (listener || address!=0)))return -1;
                pid=BitConverter.ToInt32(row[8..]);
            }
            return pid;
        }
        throw new InvalidDataException();
    }

    }
