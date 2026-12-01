using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Sikkerheit.Host.Operations;

namespace Sikkerheit.UnitTests.Operations;

public sealed class S3SecurityLogTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-10-18T12:00:00Z");
    private sealed class Clock : TimeProvider { public override DateTimeOffset GetUtcNow() => Now; }
    private sealed class FineClock : TimeProvider { public override DateTimeOffset GetUtcNow() => Now.AddTicks(1234567); }
    private static SecurityLogRecord Record() => new(Guid.NewGuid(), "organization.disable", Guid.NewGuid(), "organization",
        Guid.NewGuid().ToString(), Now, "test", Guid.NewGuid());
    private static S3LogOptions Options() => new() { Endpoint = "https://s3.test", Region = "eu-test-1", Bucket = "security-log",
        AccessKey = "test-access", SecretKey = "test-secret" };

    private sealed class Server : HttpMessageHandler
    {
        internal string Mode = "COMPLIANCE";
        internal int Days = 30;
        internal string Versioning = "Enabled";
        internal string? BadHeader;
        internal bool CorruptContent;
        internal bool Deleted;
        internal bool DuplicateVersion;
        internal bool Fail;
        internal bool PublicAcl;
        internal bool RoundRetention;
        internal string? Lifecycle;
        internal int Puts;
        internal readonly Dictionary<string, (byte[] Body, Dictionary<string, string> Headers)> Objects = new();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.StartsWith("AWS4-HMAC-SHA256 ", request.Headers.GetValues("Authorization").Single(), StringComparison.Ordinal);
            if (Fail) return new(HttpStatusCode.ServiceUnavailable);
            var query = request.RequestUri!.Query;
            if (query == "?object-lock=") return Xml($"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>{Mode}</Mode><Days>{Days}</Days></DefaultRetention></Rule></ObjectLockConfiguration>");
            if (query == "?versioning=") return Xml($"<VersioningConfiguration><Status>{Versioning}</Status></VersioningConfiguration>");
            if (query == "?lifecycle=") return Xml(Lifecycle ?? "<LifecycleConfiguration><Rule><ID>sikkerheit-journal-expiry</ID><Status>Enabled</Status><Filter><Prefix></Prefix></Filter><Expiration><Days>45</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>");
            if (query == "?acl=") return Xml(PublicAcl ? "<AccessControlPolicy><Grant><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grant></AccessControlPolicy>" : "<AccessControlPolicy><AccessControlList /></AccessControlPolicy>");
            if (query.Contains("versions=", StringComparison.Ordinal))
            {
                var objects = Objects.Select(p => new XElement("Version", new XElement("Key", p.Key), new XElement("VersionId", "v1"))).ToArray();
                return Xml(new XElement("ListVersionsResult", new XElement("IsTruncated", false), objects,
                    DuplicateVersion ? objects : [], Deleted ? new XElement("DeleteMarker", new XElement("Key", Objects.Keys.First())) : null).ToString());
            }
            var key = request.RequestUri.AbsolutePath["/security-log/".Length..];
            if (request.Method == HttpMethod.Put)
            {
                Puts++;
                Assert.Equal("*", request.Headers.GetValues("If-None-Match").Single());
                if (Objects.ContainsKey(key)) return new(HttpStatusCode.PreconditionFailed);
                var bytes = await request.Content!.ReadAsByteArrayAsync(ct);
                Assert.Equal(Convert.ToBase64String(SHA256.HashData(bytes)), request.Headers.GetValues("x-amz-checksum-sha256").Single());
                Objects[key] = (bytes, request.Headers.Where(p => p.Key.StartsWith("x-amz-", StringComparison.Ordinal))
                    .ToDictionary(p => p.Key.ToLowerInvariant(), p => p.Value.Single()));
            }
            if (!Objects.TryGetValue(key, out var stored)) return new(HttpStatusCode.NotFound);
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(CorruptContent ? "{}"u8.ToArray() : stored.Body) };
            response.Headers.TryAddWithoutValidation("x-amz-version-id", "v1");
            foreach (var header in stored.Headers) response.Headers.TryAddWithoutValidation(header.Key, header.Value);
            if (RoundRetention)
            {
                var value = DateTimeOffset.Parse(stored.Headers["x-amz-object-lock-retain-until-date"]);
                response.Headers.Remove("x-amz-object-lock-retain-until-date");
                response.Headers.TryAddWithoutValidation("x-amz-object-lock-retain-until-date", DateTimeOffset.FromUnixTimeSeconds(value.ToUnixTimeSeconds()).ToString("O"));
            }
            if (BadHeader is not null) response.Headers.Remove(BadHeader);
            return response;
        }
        private static HttpResponseMessage Xml(string value) => new(HttpStatusCode.OK) { Content = new StringContent(value) };
    }

    private static S3SecurityLog Log(Server server) => new(Options(), new HttpClient(server), new Clock());

    [Fact]
    public async Task Append_is_conditional_retained_versioned_and_replay_survives_a_delete_marker()
    {
        var server = new Server();
        var log = Log(server);
        var record = Record();
        await log.AppendAsync(record, TestContext.Current.CancellationToken);
        server.Deleted = true;
        Assert.Equal(new[] { record }, await log.ReadSinceAsync(Now.AddMinutes(-1), TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<SecurityLogUnavailableException>(() => log.AppendAsync(record, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("GOVERNANCE", 30, "Enabled")]
    [InlineData("COMPLIANCE", 29, "Enabled")]
    [InlineData("COMPLIANCE", 365, "Enabled")]
    [InlineData("COMPLIANCE", 30, "Suspended")]
    public async Task Weak_or_missing_immutability_fails_before_writing(string mode, int days, string versioning)
    {
        var server = new Server { Mode = mode, Days = days, Versioning = versioning };
        await Assert.ThrowsAsync<SecurityLogUnavailableException>(() => Log(server).AppendAsync(Record(), TestContext.Current.CancellationToken));
        Assert.Equal(0, server.Puts);
    }

    [Theory]
    [InlineData("x-amz-version-id")]
    [InlineData("x-amz-object-lock-mode")]
    [InlineData("x-amz-object-lock-retain-until-date")]
    [InlineData("x-amz-meta-sikkerheit-sha256")]
    [InlineData("x-amz-server-side-encryption")]
    public async Task An_unverified_write_is_not_reported_as_success(string header)
    {
        var server = new Server { BadHeader = header };
        await Assert.ThrowsAsync<SecurityLogUnavailableException>(() => Log(server).AppendAsync(Record(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Corrupt_content_and_duplicate_versions_abort_replay()
    {
        var server = new Server();
        var log = Log(server);
        await log.AppendAsync(Record(), TestContext.Current.CancellationToken);
        server.CorruptContent = true;
        await Assert.ThrowsAsync<SecurityLogUnavailableException>(async () => await log.ReadSinceAsync(Now, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));
        server.CorruptContent = false;
        server.DuplicateVersion = true;
        await Assert.ThrowsAsync<SecurityLogUnavailableException>(async () => await log.ReadSinceAsync(Now, TestContext.Current.CancellationToken).ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Unavailable_storage_blocks_the_restrictive_action()
    {
        var server = new Server { Fail = true };
        await Assert.ThrowsAsync<SecurityLogUnavailableException>(() => Log(server).AppendAsync(Record(), TestContext.Current.CancellationToken));
        Assert.Equal(0, server.Puts);
    }

    [Fact]
    public void Signature_matches_the_published_AWS_reference_vector()
    {
        // https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://examplebucket.s3.amazonaws.com/test.txt");
        request.Headers.Range = new(0, 9);
        S3Signing.Sign(request, [], "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1",
            DateTimeOffset.Parse("2013-05-24T00:00:00Z"));
        Assert.EndsWith("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            request.Headers.GetValues("Authorization").Single(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Public_acl_or_missing_lifecycle_blocks_writes()
    {
        foreach (var server in new[] { new Server { PublicAcl = true }, new Server { Lifecycle = "<LifecycleConfiguration/>" } })
        {
            await Assert.ThrowsAsync<SecurityLogUnavailableException>(() => Log(server).AppendAsync(Record(), TestContext.Current.CancellationToken));
            Assert.Equal(0, server.Puts);
        }
    }

    [Fact]
    public async Task Server_timestamp_normalization_does_not_reject_a_valid_retained_object()
    {
        var server = new Server { RoundRetention = true };
        var log = new S3SecurityLog(Options(), new HttpClient(server), new FineClock());
        await log.AppendAsync(Record(), TestContext.Current.CancellationToken);
        Assert.Equal(1, server.Puts);
    }

    [Theory]
    [InlineData("http://s3.test")]
    [InlineData("https://user:password@s3.test/")]
    [InlineData("https://s3.test/path")]
    [InlineData("https://s3.test/?token=bad")]
    public void Plaintext_or_credential_bearing_endpoints_are_rejected(string endpoint)
    {
        var options = Options();
        options.Endpoint = endpoint;
        Assert.Throws<InvalidOperationException>(options.Validate);
    }
}
