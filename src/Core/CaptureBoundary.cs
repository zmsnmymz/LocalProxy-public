using System.Runtime.CompilerServices;

namespace DshProxy.Core;

// One synthetic collection, not one signature. Record copies keep this stamp. Restored data
// cannot reconstruct it. One observation may be displayed repeatedly but claimed only once.
internal sealed class Capture(long at)
{
    static long serial;
    internal static long Current=>Interlocked.Read(ref serial);
    internal readonly long Number=Interlocked.Increment(ref serial);
    internal readonly long At=at;
    // Two projections of the same sample (e.g. game card and receiver) must
    // agree. Bind at first validation, before a pending claim can be rewritten.
    CaptureBoundary? owner;
    Lease? snapshot;
    internal bool Bind(CaptureBoundary source,Lease candidate){
        lock(this){
            if(Spent)return false;
            if(snapshot==null){
                owner=source;
                snapshot=candidate;
                return true;
            }
            return ReferenceEquals(owner,source)&&snapshot.Identity==candidate.Identity&&
                snapshot.Overflow==candidate.Overflow&&snapshot.Relays.SetEquals(candidate.Relays);
        }
    }
    int taken;
    internal bool Spent=>Volatile.Read(ref taken)!=0;
    internal bool Take()=>Interlocked.CompareExchange(ref taken,1,0)==0;
}

// Retain only monotone cutoffs for the lifetime of the clock, never game names or endpoints.
// Rebuilding a signer or receiver must not erase a withdrawal. Different offline runs are independent.
internal sealed class CaptureBoundary
{
    static readonly ConditionalWeakTable<IClock,CaptureBoundary> scopes=new();
    internal static CaptureBoundary For(IClock clock)=>scopes.GetValue(clock,static _=>new());
    long through=-1,serial;
    internal long Generation,Receiver;
    internal long LastIssued=-1;
    long high=-1;
    bool clockFault;

    // Mutation and receiver admission are serialized on this boundary. Claims from another
    // clock consult just the cutoffs without taking its lock.
    // A new collection after a tie may attest the maximum generation in the blocked
    // second. Neither a cached capture nor a capture in that second can renew access.
    internal bool CanContribute(Capture c)=>c.At>=Volatile.Read(ref through)&&c.Number>Volatile.Read(ref serial);
    internal bool Allows(Capture c)=>c.At>Volatile.Read(ref through)&&c.Number>Volatile.Read(ref serial);
    internal long Read(IClock clock){
        long now=clock.Seconds;
        if(now<0||now<high){
            clockFault=true;
            Withdraw(long.MaxValue);
        }
        if(clockFault)return -1;
        return high=now;
    }
    internal void Withdraw(long now){
        Volatile.Write(ref through,Math.Max(through,now));
        Volatile.Write(ref serial,Capture.Current);
        LastIssued=Math.Max(LastIssued,now);
    }
    internal long Install(){
        if(Receiver!=0)Volatile.Write(ref serial,Capture.Current);
        return ++Receiver;
    }
}
