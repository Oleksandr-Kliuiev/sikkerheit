using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalTransportWorkerInput(string Adapter,string BrokerSocket,string Host,string Service,
    IReadOnlyList<string> Checks)
{
    public string SchemaVersion=>"sikkerheit-transport-input-v1";
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public int? Port { get; init; }
}

internal sealed record ExternalTransportReply(IReadOnlyList<JsonElement> Checks,IReadOnlyList<string> UnsupportedCapabilities)
{
    internal static ExternalTransportReply Parse(ReadOnlyMemory<byte> raw,ExternalReportBinding binding)
    {
        try
        {
            if(raw.Length is <1 or >ExternalReports.MaximumBytes) throw Invalid();
            using var document=JsonDocument.Parse(raw,new JsonDocumentOptions { MaxDepth=8 });var root=document.RootElement;
            ExternalFacts.Closed(root,"schemaVersion","checks","unsupportedCapabilities");
            if(ExternalFacts.Text(root,"schemaVersion")!="sikkerheit-transport-output-v1") throw Invalid();
            var remaining=binding.ExpectedChecks.ToHashSet(StringComparer.Ordinal);var checks=new List<JsonElement>();
            foreach(var check in root.GetProperty("checks").EnumerateArray())
            {
                ExternalFacts.Closed(check,"checkId","status","reasonCode","facts");
                var id=ExternalFacts.Text(check,"checkId");
                if(!remaining.Remove(id)) throw Invalid();
                // Managed Nuclei: a match is content; matched=false only as the measured answer without a match.
                if(binding.Adapter=="nuclei" && ExternalFacts.Text(check,"status")=="observed"
                    && (check.GetProperty("facts").GetProperty("matched").ValueKind,
                        check.GetProperty("facts").GetProperty("evidenceKind").ValueKind==JsonValueKind.String
                            ? check.GetProperty("facts").GetProperty("evidenceKind").GetString() : null)
                        is not ((JsonValueKind.True,"content") or (JsonValueKind.False,"response"))) throw Invalid();
                checks.Add(check.Clone());
            }
            var unsupported=root.GetProperty("unsupportedCapabilities").EnumerateArray().Select(v=>v.GetString()).ToArray();
            // The former positive-only image cannot report matched=false; it is refused instead of read as negative evidence.
            if(remaining.Count!=0 || unsupported.Length>1 || unsupported.Any(v=>binding.Adapter switch
                { "testssl" => v!="gost_engine", _ => true })) throw Invalid();
            return new(checks.AsReadOnly(),Array.AsReadOnly(unsupported.Select(v=>v!).ToArray()));
        }
        catch(Exception error) when(error is JsonException or InvalidOperationException or KeyNotFoundException)
        { throw Invalid(); }
    }

    internal byte[] Report(ExternalReportBinding binding,DateTimeOffset started,DateTimeOffset completed)=>
        new ExternalDnsWorkerReply(false,false,[],Checks).Report(binding,started,completed);
    private static ExternalValidationException Invalid()=>new("invalid_worker_reply");
}

internal static class ExternalTransportAuthentication
{
    internal const string RequestProtocol="sikkerheit-transport-request-v2";
    internal const string ReceiptProtocol="sikkerheit-transport-receipt-v2";

    internal static ExternalNormalizerRequest Request(ExternalTransportWorkerInput input,string image,byte[] key,
        DateTimeOffset deadline,string binding,ExternalTransportGrant grant)
    {
        if(input.Adapter=="nuclei" ? input.Port is null or <1 or >65535 : input.Port is not null) throw Invalid();
        var bytes=JsonSerializer.SerializeToUtf8Bytes(input,ApiJson.Options);
        if(bytes.Length is <1 or >65536 || !ExternalNormalizerAuthentication.IsHash(binding)
            || !ExternalNormalizerAuthentication.IsHash(grant.Binding) || !ExternalNormalizerAuthentication.IsHash(grant.Token)) throw Invalid();
        var id=Guid.NewGuid().ToString("D");var expires=deadline.ToUnixTimeSeconds();
        var hash=ExternalNormalizerAuthentication.Hash(bytes);
        var signature=ExternalNormalizerAuthentication.Sign(key,RequestProtocol,id,expires.ToString(CultureInfo.InvariantCulture),image,binding,
            grant.Binding,grant.Token,hash);
        var request=JsonSerializer.SerializeToUtf8Bytes(new
        {
            protocol=RequestProtocol,requestId=id,expiresAt=expires,imageId=image,executionBinding=binding,
            admissionBinding=grant.Binding,admissionToken=grant.Token,
            inputSha256=hash,input=Convert.ToBase64String(bytes),signature,
        },ApiJson.Options);
        return new(id,expires,request,binding);
    }

    internal static ExternalDnsAttestedOutput Verify(ReadOnlyMemory<byte> bytes,ExternalNormalizerRequest request,
        string image,byte[] key,DateTimeOffset now,ExternalTransportGrant grant)
    {
        try
        {
            if(bytes.Length is <1 or >ExternalNormalizerAuthentication.MaximumFrame || now.ToUnixTimeSeconds()>=request.ExpiresAt) throw Invalid();
            using var document=JsonDocument.Parse(bytes,new JsonDocumentOptions { MaxDepth=4 });var root=document.RootElement;
            ExternalFacts.Closed(root,"protocol","requestId","requestSha256","imageId","executionBinding","outputSha256","executionMode","output","signature",
                "admissionBinding","grantTokenSha256","capacity","grantExpiresAt","acceptedAt");
            var id=ExternalFacts.Text(root,"requestId");var requestHash=ExternalFacts.Text(root,"requestSha256");
            var outputHash=ExternalFacts.Text(root,"outputSha256");var signature=ExternalFacts.Text(root,"signature");
            var output=ExternalFacts.Text(root,"output");
            var metadata=new ExternalTransportReceiptData(ExternalFacts.Text(root,"admissionBinding"),ExternalFacts.Text(root,"grantTokenSha256"),
                root.GetProperty("capacity").GetInt32(),root.GetProperty("grantExpiresAt").GetInt64(),root.GetProperty("acceptedAt").GetInt64());
            if(ExternalFacts.Text(root,"protocol")!=ReceiptProtocol || id!=request.Id || requestHash!=ExternalNormalizerAuthentication.Hash(request.Bytes)
                || ExternalFacts.Text(root,"imageId")!=image || ExternalFacts.Text(root,"executionBinding")!=request.ExecutionBinding
                || ExternalFacts.Text(root,"executionMode")!="managed" || !ExternalNormalizerAuthentication.IsHash(outputHash)
                || !ExternalNormalizerAuthentication.IsHash(signature) || output.Length is <1 or >1398104
                || metadata.AdmissionBinding!=grant.Binding || metadata.GrantTokenSha256!=grant.TokenSha256 || metadata.Capacity!=grant.Capacity
                || metadata.GrantExpiresAt!=grant.ExpiresAt || metadata.AcceptedAt>=grant.ExpiresAt
                || metadata.AcceptedAt<grant.ExpiresAt-10 || metadata.AcceptedAt>now.ToUnixTimeSeconds()) throw Invalid();
            var proof=new ExternalNormalizationProof(id,requestHash,image,outputHash,"managed",signature,request.ExecutionBinding);
            var expected=ProofSignature(key,proof,metadata);
            if(!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(expected),Convert.FromHexString(signature))) throw Invalid();
            var raw=Convert.FromBase64String(output);
            if(raw.Length is <1 or >ExternalReports.MaximumBytes || Convert.ToBase64String(raw)!=output
                || ExternalNormalizerAuthentication.Hash(raw)!=outputHash) throw Invalid();
            return new(raw,proof) { Transport=metadata };
        }
        catch(Exception error) when(error is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        { throw Invalid(); }
    }

    internal static string ProofSignature(ReadOnlySpan<byte> key,ExternalNormalizationProof proof,ExternalTransportReceiptData metadata)=>
        Convert.ToHexStringLower(HMACSHA256.HashData(key,System.Text.Encoding.ASCII.GetBytes(string.Join('\n',ReceiptProtocol,
            proof.RequestId,proof.RequestSha256,proof.ImageId,proof.ExecutionBinding,proof.OutputSha256,proof.ExecutionMode,
            metadata.AdmissionBinding,metadata.GrantTokenSha256,metadata.Capacity.ToString(CultureInfo.InvariantCulture),
            metadata.GrantExpiresAt.ToString(CultureInfo.InvariantCulture),metadata.AcceptedAt.ToString(CultureInfo.InvariantCulture)))));

    private static ExternalValidationException Invalid()=>new("normalizer_receipt_invalid");
}
