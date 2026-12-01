using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

internal sealed record ExternalTransportGrant(string Token,string Binding,int Capacity,long ExpiresAt)
{
    internal string TokenSha256=>ExternalNormalizerAuthentication.Hash(Encoding.ASCII.GetBytes(Token));
}
internal sealed record ExternalTransportReceiptData(string AdmissionBinding,string GrantTokenSha256,int Capacity,long GrantExpiresAt,long AcceptedAt);

internal static class ExternalTransportAdmission
{
    internal const string RequestProtocol="sikkerheit-transport-admission-request-v1";
    internal const string ReceiptProtocol="sikkerheit-transport-admission-receipt-v1";
    internal static string Binding(ExternalManagedContext context,JobLease lease)=>ExternalNormalizerAuthentication.Hash(
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            stage="transport_admission_v1",context.Binding.OrganizationId,context.Run.Id,context.Run.ScopeId,context.Run.ScopeRevision,
            context.Binding.AssetId,context.Binding.ProfileRevision,context.Execution.ApprovalSha256,context.Execution.ImageId,
            context.Execution.RunnerId,lease.JobId,lease.Token,context.Binding.ScopeExpiresAt,
        },ApiJson.Options));

    internal static ExternalNormalizerRequest Request(string operation,string image,string binding,string? token,byte[] key,DateTimeOffset now)
    {
        if(operation is not ("admit" or "release") || !ExternalNormalizerAuthentication.IsHash(binding)
            || operation=="admit" && token is not null || operation=="release" && (token is null || !ExternalNormalizerAuthentication.IsHash(token))) throw Invalid();
        var id=Guid.NewGuid().ToString("D");var expiry=now.ToUnixTimeSeconds()+5;
        var signature=ExternalNormalizerAuthentication.Sign(key,RequestProtocol,id,operation,expiry.ToString(CultureInfo.InvariantCulture),image,binding,token ?? "-");
        var bytes=JsonSerializer.SerializeToUtf8Bytes(new
        { protocol=RequestProtocol,requestId=id,expiresAt=expiry,operation,imageId=image,admissionBinding=binding,token,signature },ApiJson.Options);
        return new(id,expiry,bytes,binding);
    }

    internal static (string Status,ExternalTransportGrant? Grant) Verify(ReadOnlyMemory<byte> raw,ExternalNormalizerRequest request,
        string operation,string image,byte[] key,DateTimeOffset now,int expectedCapacity)
    {
        try
        {
            if(raw.Length is <1 or >8192 || now.ToUnixTimeSeconds()>=request.ExpiresAt) throw Invalid();
            using var document=JsonDocument.Parse(raw);var root=document.RootElement;
            ExternalFacts.Closed(root,"protocol","requestId","requestSha256","operation","status","imageId","admissionBinding",
                "capacity","grantExpiresAt","tokenSha256","token","signature");
            var status=ExternalFacts.Text(root,"status");var requestHash=ExternalFacts.Text(root,"requestSha256");
            var signature=ExternalFacts.Text(root,"signature");var capacity=root.GetProperty("capacity").GetInt32();
            var expiry=root.GetProperty("grantExpiresAt").GetInt64();var tokenHash=ExternalFacts.Text(root,"tokenSha256");
            var token=root.GetProperty("token").ValueKind==JsonValueKind.Null ? null : root.GetProperty("token").GetString();
            if(ExternalFacts.Text(root,"protocol")!=ReceiptProtocol || ExternalFacts.Text(root,"requestId")!=request.Id
                || requestHash!=ExternalNormalizerAuthentication.Hash(request.Bytes) || ExternalFacts.Text(root,"operation")!=operation
                || ExternalFacts.Text(root,"imageId")!=image || ExternalFacts.Text(root,"admissionBinding")!=request.ExecutionBinding
                || capacity is <1 or >4 || !ExternalNormalizerAuthentication.IsHash(signature)
                || operation=="admit" && status is not ("granted" or "busy") || operation=="release" && status is not ("released" or "cancelling" or "absent")) throw Invalid();
            if(status=="granted")
            {
                if(token is null || !ExternalNormalizerAuthentication.IsHash(token) || expiry<=now.ToUnixTimeSeconds() || expiry>now.ToUnixTimeSeconds()+10
                    || tokenHash!=ExternalNormalizerAuthentication.Hash(Encoding.ASCII.GetBytes(token))) throw Invalid();
            }
            else if(token is not null || expiry!=0 || tokenHash!="-") throw Invalid();
            var expected=ExternalNormalizerAuthentication.Sign(key,ReceiptProtocol,request.Id,requestHash,operation,status,image,
                request.ExecutionBinding,capacity.ToString(CultureInfo.InvariantCulture),expiry.ToString(CultureInfo.InvariantCulture),tokenHash);
            if(!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(expected),Convert.FromHexString(signature))) throw Invalid();
            if(capacity!=expectedCapacity) throw new ExternalValidationException("normalizer_capacity_mismatch");
            return (status,token is null ? null : new(token,request.ExecutionBinding,capacity,expiry));
        }
        catch(Exception error) when(error is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        { throw Invalid(); }
    }

    private static ExternalValidationException Invalid()=>new("normalizer_receipt_invalid");
}
