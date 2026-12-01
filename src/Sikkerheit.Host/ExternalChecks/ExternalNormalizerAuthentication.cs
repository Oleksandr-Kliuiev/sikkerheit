using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sikkerheit.Host.Platform;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalNormalizationProof(string RequestId, string RequestSha256, string ImageId,
    string OutputSha256, string ExecutionMode, string Signature, string ExecutionBinding);
public sealed record ExternalDnsAttestedOutput(ReadOnlyMemory<byte> Output, ExternalNormalizationProof Proof)
{
    internal ExternalTransportReceiptData? Transport { get; init; }
}
internal sealed record ExternalNormalizerRequest(string Id, long ExpiresAt, byte[] Bytes, string ExecutionBinding);

internal static class ExternalNormalizerAuthentication
{
    internal const int MaximumFrame = 1500000;
    internal const string RequestProtocol = "sikkerheit-dns-normalize-request-v1";
    internal const string ReceiptProtocol = "sikkerheit-dns-normalize-receipt-v1";

    internal static ExternalNormalizerRequest Request(ExternalDnsWorkerInput input, string image, byte[] key, DateTimeOffset now,
        string executionBinding)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(input, ApiJson.Options);
        if (bytes.Length is 0 or > ExternalReports.MaximumBytes || !IsHash(executionBinding)) throw Invalid();
        var id = Guid.NewGuid().ToString("D"); var expires = now.ToUnixTimeSeconds() + 30;
        var hash = Hash(bytes);
        var signature = Sign(key, RequestProtocol, id, expires.ToString(CultureInfo.InvariantCulture), image, executionBinding, hash);
        var request = JsonSerializer.SerializeToUtf8Bytes(new
        {
            protocol = RequestProtocol, requestId = id, expiresAt = expires, imageId = image,
            executionBinding, inputSha256 = hash, input = Convert.ToBase64String(bytes), signature,
        }, ApiJson.Options);
        if (request.Length > MaximumFrame) throw Invalid();
        return new(id, expires, request, executionBinding);
    }

    internal static ExternalDnsAttestedOutput Verify(ReadOnlyMemory<byte> bytes, ExternalNormalizerRequest request,
        string image, byte[] key, bool allowQualification, DateTimeOffset now)
    {
        try
        {
            if (bytes.Length is 0 or > MaximumFrame || now.ToUnixTimeSeconds() >= request.ExpiresAt) throw Invalid();
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 4 });
            var root = document.RootElement;
            ExternalFacts.Closed(root, "protocol", "requestId", "requestSha256", "imageId", "executionBinding", "outputSha256", "executionMode", "output", "signature");
            var protocol = ExternalFacts.Text(root, "protocol"); var id = ExternalFacts.Text(root, "requestId");
            var requestHash = ExternalFacts.Text(root, "requestSha256"); var responseImage = ExternalFacts.Text(root, "imageId");
            var outputHash = ExternalFacts.Text(root, "outputSha256"); var mode = ExternalFacts.Text(root, "executionMode");
            var signature = ExternalFacts.Text(root, "signature"); var output = ExternalFacts.Text(root, "output");
            var executionBinding = ExternalFacts.Text(root, "executionBinding");
            if (protocol != ReceiptProtocol || id != request.Id || requestHash != Hash(request.Bytes) || responseImage != image
                || mode != "managed" && !(allowQualification && mode == "qualification")
                || executionBinding!=request.ExecutionBinding || !IsHash(outputHash) || !IsHash(signature) || output.Length is 0 or > 1398104) throw Invalid();
            var expected = Sign(key, protocol, id, requestHash, image, executionBinding, outputHash, mode);
            if (!CryptographicOperations.FixedTimeEquals(Convert.FromHexString(expected), Convert.FromHexString(signature))) throw Invalid();
            var raw = Convert.FromBase64String(output);
            if (raw.Length is 0 or > ExternalReports.MaximumBytes || Convert.ToBase64String(raw) != output || Hash(raw) != outputHash) throw Invalid();
            return new(raw, new(id, requestHash, image, outputHash, mode, signature, executionBinding));
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or KeyNotFoundException
            or FormatException or ExternalValidationException)
        { throw Invalid(); }
    }

    internal static string Hash(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    internal static string Sign(byte[] key, params string[] fields) => Convert.ToHexStringLower(
        HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(string.Join('\n', fields))));
    internal static bool IsHash(string value) => value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static ExternalValidationException Invalid() => new("normalizer_receipt_invalid");
}
