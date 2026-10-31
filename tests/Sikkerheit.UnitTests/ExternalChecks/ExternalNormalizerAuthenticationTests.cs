using System.Text;
using System.Text.Json.Nodes;
using Sikkerheit.Host.ExternalChecks;

namespace Sikkerheit.UnitTests.ExternalChecks;

public sealed class ExternalNormalizerAuthenticationTests
{
    // Public deterministic fixture. It is never used as a runtime authentication key.
    private static readonly byte[] Key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-29T09:00:00Z");
    private static readonly string Image = "sha256:" + new string('a', 64);
    private static ExternalNormalizerRequest Request() => ExternalNormalizerAuthentication.Request(
        new("example.test", ["spf"], [], null), Image, Key, Now, new string('c',64));
    private static JsonObject Receipt(ExternalNormalizerRequest request, string mode = "managed")
    {
        var output = Encoding.UTF8.GetBytes("{\"state\":\"fixture\"}");
        var requestHash = ExternalNormalizerAuthentication.Hash(request.Bytes); var outputHash = ExternalNormalizerAuthentication.Hash(output);
        return new()
        {
            ["protocol"] = ExternalNormalizerAuthentication.ReceiptProtocol, ["requestId"] = request.Id,
            ["requestSha256"] = requestHash, ["imageId"] = Image, ["outputSha256"] = outputHash,
            ["executionMode"] = mode, ["output"] = Convert.ToBase64String(output),
            ["executionBinding"] = request.ExecutionBinding,
            ["signature"] = ExternalNormalizerAuthentication.Sign(Key, ExternalNormalizerAuthentication.ReceiptProtocol,
                request.Id, requestHash, Image, request.ExecutionBinding, outputHash, mode),
        };
    }
    private static byte[] Bytes(JsonObject value) => Encoding.UTF8.GetBytes(value.ToJsonString());

    [Fact]
    public void Request_binds_the_exact_serialized_snapshot_and_has_a_short_canonical_expiry()
    {
        var request = Request(); var value = JsonNode.Parse(request.Bytes)!;
        Assert.Equal(Now.ToUnixTimeSeconds() + 30, request.ExpiresAt);
        Assert.Equal(request.Id, value["requestId"]!.GetValue<string>());
        var input = Convert.FromBase64String(value["input"]!.GetValue<string>());
        Assert.Equal(ExternalNormalizerAuthentication.Hash(input), value["inputSha256"]!.GetValue<string>());
        Assert.Contains("sikkerheit-checkdmarc-input-v1", Encoding.UTF8.GetString(input));
        Assert.DoesNotContain("signature", Encoding.UTF8.GetString(input));
    }

    [Theory]
    [InlineData("protocol", "wrong")]
    [InlineData("requestId", "00000000-0000-0000-0000-000000000000")]
    [InlineData("requestSha256", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    [InlineData("imageId", "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    [InlineData("outputSha256", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    [InlineData("executionBinding", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    [InlineData("executionMode", "qualification")]
    [InlineData("output", "e30=")]
    [InlineData("signature", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")]
    public void Every_receipt_binding_and_its_payload_are_tamper_evident(string field, string replacement)
    {
        var request = Request(); var value = Receipt(request); value[field] = replacement;
        Assert.Equal("normalizer_receipt_invalid", Assert.Throws<ExternalValidationException>(() =>
            ExternalNormalizerAuthentication.Verify(Bytes(value), request, Image, Key, true, Now)).Code);
    }

    [Fact]
    public void Qualification_receipt_needs_explicit_local_opt_in_and_retains_its_mode()
    {
        var request = Request(); var bytes = Bytes(Receipt(request, "qualification"));
        Assert.Throws<ExternalValidationException>(() => ExternalNormalizerAuthentication.Verify(bytes, request, Image, Key, false, Now));
        var verified = ExternalNormalizerAuthentication.Verify(bytes, request, Image, Key, true, Now);
        Assert.Equal("qualification", verified.Proof.ExecutionMode); Assert.Equal(Image, verified.Proof.ImageId);
        Assert.Equal(ExternalNormalizerAuthentication.Hash(verified.Output.Span), verified.Proof.OutputSha256);
    }

    [Fact]
    public void A_valid_receipt_cannot_be_replayed_for_another_request_or_after_its_deadline()
    {
        var request = Request(); var bytes = Bytes(Receipt(request));
        Assert.Throws<ExternalValidationException>(() => ExternalNormalizerAuthentication.Verify(bytes, Request(), Image, Key, false, Now));
        Assert.Throws<ExternalValidationException>(() => ExternalNormalizerAuthentication.Verify(bytes, request, Image, Key, false, Now.AddSeconds(30)));
        Assert.Throws<ExternalValidationException>(() => ExternalNormalizerAuthentication.Verify(bytes, request, Image, new byte[32], false, Now));
    }

    [Fact]
    public void Unknown_and_duplicate_receipt_fields_fail_closed()
    {
        var request = Request(); var value = Receipt(request); value["sourceKind"] = "managed_runner";
        Assert.Throws<ExternalValidationException>(() => ExternalNormalizerAuthentication.Verify(Bytes(value), request, Image, Key, false, Now));
        var text = Receipt(request).ToJsonString().Insert(1, "\"executionMode\":\"managed\",");
        Assert.Throws<ExternalValidationException>(() => ExternalNormalizerAuthentication.Verify(Encoding.UTF8.GetBytes(text), request, Image, Key, false, Now));
    }

    [Theory]
    [InlineData("relative.sock", 32, "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("/tmp/runner.sock", 31, "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("/tmp/runner.sock", 32, "latest")]
    public void Client_configuration_requires_a_local_absolute_socket_key_and_exact_digest(string path, int length, string image)
    {
        Assert.Throws<ExternalValidationException>(() => new ExternalDnsSocketNormalizer(path, image, new byte[length], TimeProvider.System));
    }
}
