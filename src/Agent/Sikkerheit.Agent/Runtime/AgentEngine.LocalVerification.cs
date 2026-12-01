namespace Sikkerheit.Agent.Runtime;

public sealed partial class AgentEngine
{
    private readonly object _verificationGate = new();
    private DateTimeOffset? _verificationRequestedAt;
    private DateTimeOffset? _lastVerificationRequestAt;
    private static readonly TimeSpan VerificationLifetime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan VerificationCooldown = TimeSpan.FromMinutes(1);

    /// <summary>Privileged local request only. No policy/state DB edit, new identity or alternative upload path.</summary>
    public bool RequestLocalVerification()
    {
        lock (_verificationGate)
        {
            var now = Now;
            if (_lastVerificationRequestAt is { } last && now < last + VerificationCooldown) return false;
            _verificationRequestedAt = _lastVerificationRequestAt = now;
            return true;
        }
    }

    private bool LocalVerificationPending()
    {
        lock (_verificationGate)
        {
            if (_verificationRequestedAt is { } at && Now >= at && Now <= at + VerificationLifetime) return true;
            _verificationRequestedAt = null;
            return false;
        }
    }

    private void CompleteLocalVerification()
    {
        lock (_verificationGate) _verificationRequestedAt = null;
    }
}
