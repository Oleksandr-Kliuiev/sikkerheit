using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sikkerheit.Agent.Api;
using Sikkerheit.Agent.Storage;

namespace Sikkerheit.Agent.Runtime;

public sealed partial class AgentEngine
{
    // A locally valid batch rejected by another contract version must not be treated as corrupt.
    // Keep the FIFO head and exact bytes; normal retention/byte quotas still apply.
    private bool HoldUnacknowledgedSchemaBatch(BufferedBatch batch, ApiResult result)
    {
        var blocked = _s.State.GetBool(StateKeys.DeliverySchemaBlocked);
        var rejectedOwnValid = result.Status == 422 && result.ProblemCode == "schema_violation"
            && _s.Builder.MatchesOwnSchema(batch.Body);
        var missingAcknowledgement = blocked && result.IsSuccess && !MatchesRetainedReceipt(batch, result.Body);
        if (!rejectedOwnValid && !missingAcknowledgement) return false;

        _s.State.SetBool(StateKeys.DeliverySchemaBlocked, true);
        _log.LogWarning(rejectedOwnValid
            ? "Server schema rejection of a locally valid batch; delivery is unconfirmed and the queued bytes are retained"
            : "Server response does not acknowledge the retained batch; delivery remains unconfirmed");
        // Reuse the persisted SubmitScan backoff without changing the catalog's permanent-error routes.
        ApplyFailure(new ApiResult(AgentOperation.SubmitScan, 0, null, null, null, null, null));
        return true;
    }

    private bool MatchesRetainedReceipt(BufferedBatch batch, JsonElement? body)
    {
        if (body is not { } receipt || !_s.Api.Matches("ScanReceipt", receipt)) return false;
        return string.Equals(receipt.GetProperty("scanId").GetString(), batch.ScanId, StringComparison.OrdinalIgnoreCase)
            && receipt.GetProperty("sequence").TryGetDecimal(out var sequence) && sequence == batch.Sequence;
    }
}
