namespace DshProxy.Core;

// A control response only authorizes a probe. The commit point is the matching target receipt.
public sealed class LineTrial(Candidate decision)
{
    public string? Committed {get;private set;}
    public string? Pending {get;private set;}
    public bool Blocked {get;private set;}
    public int Revision {get;private set;}
    public string? Begin(bool availableA,bool availableB){
        if(Blocked || Pending!=null)throw new InvalidOperationException();
        Revision=checked(Revision+1);
        Pending=Independent.SelectLab(decision,availableA,availableB);
        if(Pending==null)Blocked=true;
        return Pending;
    }
    public bool Confirm(int revision,string? verifiedTarget){
        if(Blocked || Pending==null || revision!=Revision || verifiedTarget!=Pending)return false;
        Committed=Pending;Pending=null;
        return true;
    }
    public string? Compensate(int revision){
        if(Blocked || Pending==null || revision!=Revision)throw new InvalidOperationException();
        Revision=checked(Revision+1);
        Pending=Committed;
        if(Pending==null)Blocked=true;
        return Pending;
    }
    public void Stop(){Pending=null;Blocked=true;}
}
