using System.Net;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Sikkerheit.Host.Operations;

namespace Sikkerheit.UnitTests.Operations;

public sealed class S3SessionCredentialTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-19T00:00:00Z");
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Current = Now;
        public override DateTimeOffset GetUtcNow() => Current;
    }
    private sealed class Handler : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            Assert.Equal("temporary-token+/=", request.Headers.GetValues("x-amz-security-token").Single());
            var authorization = request.Headers.GetValues("Authorization").Single();
            Assert.Contains("x-amz-security-token", authorization, StringComparison.Ordinal);
            Assert.DoesNotContain("temporary-token", authorization, StringComparison.Ordinal);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
    private static S3LogOptions Options() => new()
    {
        Endpoint = "https://s3.eu-north-1.amazonaws.com", Region = "eu-north-1", Bucket = "security-log",
        AccessKey = "ASIA-SYNTHETIC", SecretKey = "synthetic-secret", SessionToken = "temporary-token+/=",
        CredentialsExpireAt = Now.AddHours(1),
    };

    [Fact]
    public async Task Session_token_is_signed_and_expiry_is_rechecked_before_each_request()
    {
        var options = Options();
        options.Validate();
        var clock = new Clock();
        var handler = new Handler();
        var transport = new S3Transport(options, new HttpClient(handler), clock);
        using var first = await transport.SendAsync(HttpMethod.Get, null, null, null, null, TestContext.Current.CancellationToken);
        clock.Current = options.CredentialsExpireAt!.Value;
        var error = await Assert.ThrowsAsync<SecurityLogUnavailableException>(() =>
            transport.SendAsync(HttpMethod.Get, null, null, null, null, TestContext.Current.CancellationToken));
        Assert.Equal(1, handler.Calls);
        Assert.DoesNotContain(options.SessionToken!, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(options.SecretKey, error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("unsafe\r\nheader")]
    [InlineData("leading space")]
    [InlineData("token\u0000value")]
    public void Temporary_keys_with_missing_or_unsafe_token_are_rejected(string? token)
    {
        var options = Options();
        options.SessionToken = token;
        Assert.Throws<InvalidOperationException>(options.Validate);
    }

    [Fact]
    public void Token_requires_explicit_expiry_and_expiry_requires_token()
    {
        var options = Options();
        options.CredentialsExpireAt = null;
        Assert.Throws<InvalidOperationException>(options.Validate);
        options = Options();
        options.AccessKey = "static-key";
        options.SessionToken = null;
        Assert.Throws<InvalidOperationException>(options.Validate);
        options.CredentialsExpireAt = null;
        options.Validate();
    }

    [Fact]
    public void Different_session_token_changes_signature_and_duplicate_token_is_rejected()
    {
        using var first = new HttpRequestMessage(HttpMethod.Get, "https://s3.eu-north-1.amazonaws.com/security-log?acl=");
        using var second = new HttpRequestMessage(HttpMethod.Get, first.RequestUri);
        S3Signing.Sign(first, [], "access", "secret", "eu-north-1", Now, "session-one");
        S3Signing.Sign(second, [], "access", "secret", "eu-north-1", Now, "session-two");
        Assert.NotEqual(first.Headers.GetValues("Authorization").Single(), second.Headers.GetValues("Authorization").Single());
        using var duplicate = new HttpRequestMessage(HttpMethod.Get, first.RequestUri);
        duplicate.Headers.Add("x-amz-security-token", "wrong-session");
        Assert.Throws<InvalidOperationException>(() => S3Signing.Sign(duplicate, [], "access", "secret", "eu-north-1", Now, "session-one"));
    }

    [Fact]
    public void Restore_static_identity_does_not_inherit_runtime_session_or_expiry()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Hosting:Profile"] = "Vps", ["SecurityLog:S3:Endpoint"] = "https://s3.test",
            ["SecurityLog:S3:Region"] = "eu-test-1", ["SecurityLog:S3:Bucket"] = "security-log",
            ["SecurityLog:S3:AccessKey"] = "ASIA-runtime", ["SecurityLog:S3:SecretKey"] = "runtime-secret",
            ["SecurityLog:S3:SessionToken"] = "runtime-token", ["SecurityLog:S3:CredentialsExpireAt"] = Now.AddHours(-1).ToString("O"),
            ["Restore:S3:AccessKey"] = "readonly-key", ["Restore:S3:SecretKey"] = "readonly-secret",
        }).Build();
        var services = new ServiceCollection().AddSingleton<IFileStore>(new LocalFileStore(Path.GetTempPath()))
            .AddSingleton<TimeProvider>(new Clock());
        services.AddHttpClient("S3SecurityLog");
        using var provider = services.BuildServiceProvider();
        // A leftover runtime token OR expiry would make this static restore pair invalid.
        var stores = RestoreReplayCommand.StoresOf(provider, configuration, drill: true, out var refusal);
        Assert.Null(refusal);
        Assert.IsType<S3SecurityLog>(stores!.SecurityLog);
    }
}
