using Sikkerheit.Agent.Status;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Runtime;

public sealed partial class AgentEngine
{
    private bool _scanning;
    public Action? LocalStatusChanged { private get; set; }

    public LocalAgentStatus LocalStatus(bool running = true)
    {
        var state = _position.State == AgentState.Backoff ? _position.BackoffReturn ?? AgentState.Active : _position.State;
        var deliveryBlocked = _s.State.GetBool(StateKeys.DeliverySchemaBlocked);
        var label = state == AgentState.Active && deliveryBlocked ? "deliveryblocked"
            : state == AgentState.Active && _s.State.GetBool(StateKeys.ConfigRejected) ? "configurationrejected" : state.ToString().ToLowerInvariant();
        return new(1, Now, Environment.ProcessId, _s.AgentVersion, label,
            deliveryBlocked || _position.State == AgentState.Backoff ? "retrying" : _s.Api.LastRequestSucceeded switch { true => "available", false => "retrying", null => "unknown" },
            running, _scanning, _s.State.GetTime(StateKeys.LastCheckInAt), _s.State.GetTime(StateKeys.LastScanAt),
            _configuration?.CheckInIntervalHours ?? 4);
    }

    private async Task RunScanWithStatusAsync(CancellationToken ct)
    {
        _scanning = true;
        try { LocalStatusChanged?.Invoke(); await RunScanAsync(ct).ConfigureAwait(false); }
        finally { _scanning = false; LocalStatusChanged?.Invoke(); }
    }
}
