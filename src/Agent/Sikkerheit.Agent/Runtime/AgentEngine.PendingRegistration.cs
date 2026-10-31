using System.Text;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.Protocol;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Runtime;

public sealed partial class AgentEngine
{
    /// <summary>A Windows installation without a customer key waits for a portal Admin to assign it.</summary>
    private async Task RequestOrClaimPendingAsync(CancellationToken ct)
    {
        _enrollNow = false;
        _s.State.SetTime(StateKeys.LastEnrollAttemptAt, Now);
        Apply(AgentStateMachine.On(_position, AgentEvent.EnrollmentKeyMissing));
        if (_s.State.Get(StateKeys.PendingApprovalId) is { } savedId && Guid.TryParse(savedId, out var requestId))
        {
            using var deviceKey = _s.Keys.Open();
            if (deviceKey is null)
            {
                _s.State.Set(StateKeys.PendingApprovalId, null);
                _s.State.Set(StateKeys.PendingEnrollment, null);
                return;
            }
            var signed = Encoding.UTF8.GetBytes($"sikkerheit-pending-claim-v1\n{requestId:D}\n{InstallationId():D}\n{deviceKey.PublicKey.Thumbprint()}");
            var result = await _s.Api.ClaimPendingRegistrationAsync(requestId, Base64Url.Encode(deviceKey.Sign(signed)), ct).ConfigureAwait(false);
            if (result.Status == 202) return;
            if (result.Status == 201 && result.Body is { } json && json.TryGetProperty("deviceId", out var id) &&
                Guid.TryParse(id.GetString(), out var deviceId))
            {
                _s.State.Set(StateKeys.DeviceId, deviceId.ToString("D"));
                _s.State.Set(StateKeys.PendingApprovalId, null);
                _s.State.Set(StateKeys.PendingEnrollment, null);
                _s.State.Set(StateKeys.LastEnrollAttemptAt, null);
                _token = null;
                _refreshConfiguration = true;
                ResetBackoff(AgentOperation.Enroll);
                Apply(AgentStateMachine.On(_position, AgentEvent.Enrolled));
                return;
            }
            if (result.Status == 404)
            {
                _s.State.Set(StateKeys.PendingApprovalId, null);
                _s.State.Set(StateKeys.PendingEnrollment, null);
                _enrollNow = true;
                return;
            }
            ApplyFailure(result.IsSuccess ? result with { Status = 0, Transport = new InvalidDataException("Claim response") } : result);
            return;
        }
        var body = await PrepareEnrollmentAsync(ct).ConfigureAwait(false);
        if (body is null) return;
        var request = await _s.Api.RequestPendingRegistrationAsync(body, ct).ConfigureAwait(false);
        if (request.Status == 201 && request.Body is { } response && response.TryGetProperty("requestId", out var requestIdJson) &&
            Guid.TryParse(requestIdJson.GetString(), out var registeredId))
        {
            _s.State.Set(StateKeys.PendingApprovalId, registeredId.ToString("D"));
            _s.State.SetTime(StateKeys.LastEnrollAttemptAt, Now);
            ResetBackoff(AgentOperation.Enroll);
            return;
        }
        AfterEnrollFailure(request.IsSuccess ? request with { Status = 0, Transport = new InvalidDataException("Pending registration response") } : request);
    }
}
