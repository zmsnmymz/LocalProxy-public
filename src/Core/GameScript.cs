namespace DshProxy.Core;

public enum GameAction { Start, SwitchNode, SwitchGame, Cancel, Crash }

public sealed class GameScript
{
    const string WtA = "192.0.2.40:41001", WtB = "192.0.2.41:41002";
    const string MdA = "192.0.2.42:41003", MdB = "192.0.2.43:41004";
    long at, gen;
    Observation current = new(0, UuState.Open);

    public Observation Current => Copy(current);

    public Observation Apply(GameAction action)
    {
        at++;
        current = action switch
        {
            GameAction.Start => Restart(),
            GameAction.SwitchNode when current.State == UuState.Active => Active(current.Game, current.Node == "A" ? "B" : "A"),
            GameAction.SwitchGame when current.State == UuState.Active => Active(current.Game == "WT" ? "MD" : "WT", "A"),
            GameAction.Cancel => new Observation(at, UuState.Stopped, Relays: []),
            GameAction.Crash => new Observation(at, UuState.Exited, Relays: []),
            _ => current with { At = at }
        };
        return Copy(current);
    }

    Observation Restart()
    {
        gen++;
        return Active("WT", "A");
    }

    Observation Active(string game, string node)
    {
        var relay = game == "WT" ? (node == "A" ? WtA : WtB) : (node == "A" ? MdA : MdB);
        return new(at, UuState.Active, game, node, gen, true, true, [relay]);
    }

    static Observation Copy(Observation o) => o.Relays is null ? o : o with { Relays = o.Relays.ToArray() };
}
