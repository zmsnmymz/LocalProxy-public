namespace DshProxy.Core;

// Offline receiver. Check the independent clock on use, with no timer or production writer.
public sealed class LeaseReceiver
{
    readonly IClock clock;
    readonly CaptureBoundary boundary;
    readonly long restart,receiver;
    Lease? accepted;
    bool revoked;

    public LeaseReceiver(IClock independentClock){
        clock=independentClock;
        boundary=CaptureBoundary.For(clock);
        lock(boundary){
            receiver=boundary.Install();
            restart=Lease.Claim.CurrentSerial;
        }
    }
    void Drop(){
        if(accepted?.Issuance is {} claim)claim.Closed=true;
        accepted=null;
    }
    long Advance(){
        if(revoked||boundary.Receiver!=receiver){Drop();return -1;}
        var now=boundary.Read(clock);
        if(now<0||accepted!=null&&!accepted.IsLive(now))Drop();
        return now;
    }
    public bool Offer(Lease source){
        lock(boundary){
            var now=Advance();
            if(now<0||ReferenceEquals(accepted,source))return false;
            var claim=source.Issuance;
            if(source.State!=UuState.Active||source.Until<5){
                // Ordinary withdrawals have no authority to raise the generation.
                if(claim is {Conflict:true}&&claim.Evidence.At>=boundary.LastIssued&&
                   claim.Take(source,boundary,restart,now,floorOnly:true))
                    boundary.Generation=Math.Max(boundary.Generation,claim.Generation);
                boundary.Withdraw(now);
                Drop();
                return false;
            }
            long issued=source.Until-5;
            if(issued<boundary.LastIssued)return false;
            if(issued==boundary.LastIssued){
                // Separate producers can issue two real claims in one tick. Only an
                // original, eligible and unspent claim may contribute to the maximum.
                if(claim!=null&&claim.Take(source,boundary,restart,now,floorOnly:true)){
                    boundary.Generation=Math.Max(boundary.Generation,claim.Generation);
                    claim.Closed=true;
                }
                boundary.Withdraw(now);
                Drop();
                return false;
            }
            if(claim!=null&&claim.Generation<boundary.Generation)return false;
            if(claim==null||!claim.Take(source,boundary,restart,now)){
                Drop();
                return false;
            }
            Drop();
            accepted=source;
            boundary.LastIssued=issued;
            boundary.Generation=claim.Generation;
            return true;
        }
    }
    public bool WouldMatch(string identity,string game,Entry entry,string endpoint){
        lock(boundary){
            long now=Advance();
            return now>=0&&accepted?.WouldYield(now,identity,game,entry,endpoint)==true;
        }
    }
    public void Revoke(){
        lock(boundary){
            if(!revoked&&boundary.Receiver==receiver)boundary.Withdraw(boundary.Read(clock));
            Drop();revoked=true;
        }
    }
}
