using System.Security.Cryptography;
using System.Text.Json;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

/// <summary>Created only after HMAC, exact execution context, output bytes, final facts and time were verified.</summary>
internal sealed record ExternalManagedEvidence(ValidatedExternalReport Result,byte[] Report,string Manifest)
{
    internal static string Binding(ExternalManagedContext context,JobLease lease)=>ExternalNormalizerAuthentication.Hash(
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            context.Binding.OrganizationId,context.Run.Id,context.Run.ScopeId,context.Run.ScopeRevision,
            context.Binding.AssetId,context.Binding.ProfileRevision,context.Execution.ApprovalSha256,
            context.Execution.ImageId,context.Execution.RunnerId,lease.JobId,lease.Token,
            context.Execution.StartedAt,context.Execution.DeadlineAt,
        },ApiJson.Options));

    internal static ExternalManagedEvidence Verify(ExternalManagedContext context,JobLease lease,ReadOnlyMemory<byte> report,
        IReadOnlyList<ExternalDnsAttestedOutput> outputs,ReadOnlySpan<byte> authenticationKey,DateTimeOffset now,int transportSlots=2)
    {
        if (authenticationKey.Length!=32 || outputs.Count is <1 or >32 || outputs.Count>context.Execution.Normalizations
            || outputs.Sum(o=>(long)o.Output.Length)>2*ExternalReports.MaximumBytes) throw Invalid();
        var binding=Binding(context,lease); var seen=new HashSet<string>(StringComparer.Ordinal);
        for (var i=0;i<outputs.Count;i++)
        {
            var value=outputs[i]; var p=value.Proof;
            if (p.ExecutionMode!="managed" || p.ExecutionBinding!=binding || p.ImageId!=context.Execution.ImageId
                || !Guid.TryParseExact(p.RequestId,"D",out var id) || id.ToString("D")!=p.RequestId || !seen.Add(p.RequestId)
                || !ExternalNormalizerAuthentication.IsHash(p.RequestSha256) || !ExternalNormalizerAuthentication.IsHash(p.OutputSha256)
                || !ExternalNormalizerAuthentication.IsHash(p.Signature)
                || value.Output.Length is 0 or >ExternalReports.MaximumBytes || ExternalNormalizerAuthentication.Hash(value.Output.Span)!=p.OutputSha256)
                throw Invalid();
            var expected=context.Binding.Adapter=="checkdmarc" ? HMACSHA256.HashData(authenticationKey,System.Text.Encoding.ASCII.GetBytes(string.Join('\n',
                ExternalNormalizerAuthentication.ReceiptProtocol,p.RequestId,p.RequestSha256,p.ImageId,p.ExecutionBinding,p.OutputSha256,p.ExecutionMode)))
                : value.Transport is { } transport ? Convert.FromHexString(ExternalTransportAuthentication.ProofSignature(authenticationKey,p,transport))
                : throw Invalid();
            if (!CryptographicOperations.FixedTimeEquals(expected,Convert.FromHexString(p.Signature))) throw Invalid();
            if(context.Binding.Adapter=="checkdmarc")
            {
                var reply=ExternalDnsWorkerReply.Parse(value.Output,context.Binding.ExpectedChecks);
                if(reply.NeedsInput!=(i<outputs.Count-1)) throw Invalid();
            }
            else
            {
                if(outputs.Count!=1 || context.Execution.TcpConnections<1 || context.Execution.TransferBytes<1) throw Invalid();
                var metadata=value.Transport!;
                if(metadata.AdmissionBinding!=ExternalTransportAdmission.Binding(context,lease)
                    || !ExternalNormalizerAuthentication.IsHash(metadata.GrantTokenSha256) || metadata.Capacity!=transportSlots
                    || context.Execution.StartedAt is null || context.Execution.DeadlineAt is null
                    || metadata.AcceptedAt<context.Execution.StartedAt.Value.ToUnixTimeSeconds()
                    || metadata.AcceptedAt>=context.Execution.DeadlineAt.Value.ToUnixTimeSeconds()
                    || metadata.GrantExpiresAt<=metadata.AcceptedAt || metadata.GrantExpiresAt>metadata.AcceptedAt+10) throw Invalid();
                ExternalTransportReply.Parse(value.Output,context.Binding);
            }
        }
        var result=ExternalReports.Validate(report,context.Binding,now);
        if (context.Execution.StartedAt is null || context.Execution.DeadlineAt is null
            || result.StartedAt<context.Execution.StartedAt || result.CompletedAt>context.Execution.DeadlineAt) throw Invalid();
        if(context.Binding.Adapter!="checkdmarc" && outputs[0].Transport!.AcceptedAt>result.CompletedAt.ToUnixTimeSeconds()) throw Invalid();
        using var final=JsonDocument.Parse(outputs[^1].Output); using var document=JsonDocument.Parse(report);
        if (!JsonElement.DeepEquals(final.RootElement.GetProperty("checks"),document.RootElement.GetProperty("checks"))) throw Invalid();
        var manifest=JsonSerializer.Serialize(new
        {
            schemaVersion="sikkerheit-managed-execution-v1",executionBinding=binding,context.Execution.RunnerId,
            context.Execution.ImageId,context.Execution.ApprovalSha256,lease.JobId,lease.Token,result.Digest,
            context.Execution.DnsRequests,context.Execution.PolicyRequests,context.Execution.Normalizations,
            context.Execution.TcpConnections,context.Execution.TransferBytes,
            transportAdmission=outputs.Count==1 ? outputs[0].Transport : null,
            unsupportedCapabilities=context.Binding.Adapter=="checkdmarc" ? [] : ExternalTransportReply.Parse(outputs[^1].Output,context.Binding).UnsupportedCapabilities,
            receipts=outputs.Select(o=>o.Proof).ToArray(),
        },ApiJson.Options);
        if (System.Text.Encoding.UTF8.GetByteCount(manifest)>131072) throw Invalid();
        return new(result,report.ToArray(),manifest);
    }

    private static ExternalValidationException Invalid()=>new("managed_evidence_invalid");
}
