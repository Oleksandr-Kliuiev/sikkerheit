using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

public sealed class NativePlatformSecurityTests(PostgresFixture postgres)
{
    public static bool Enabled => NativePlatformData.Enabled;
    [Theory(SkipUnless = nameof(Enabled), Skip = "Explicit private native platform laboratory only")]
    [InlineData("windows")]
    [InlineData("macos")]
    public async Task Invalid_identity_platform_payload_replay_and_expired_session_are_rejected(string platform)
    {
        await using var host = await NativePlatformData.HostAsync(postgres, platform);
        var agent = host.NewAgent("SECURITY-" + platform);
        var errors = new List<string>();
        using var wrong = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var badSignature = await agent.EnrollAsync(new() { Platform = platform, SigningKey = wrong });
        Assert.Equal(HttpStatusCode.Unauthorized, badSignature.Status); errors.Add(badSignature.Text);
        var tamper = await agent.EnrollAsync(new() { Platform = platform, Edit = b =>
        { b["platform"] = platform == "windows" ? "macos" : "windows"; return b; } });
        Assert.Equal(HttpStatusCode.Unauthorized, tamper.Status); errors.Add(tamper.Text);
        var nonce = await agent.NonceAsync();
        await agent.EnrollOkAsync(new() { Platform = platform, Nonce = nonce });
        var replay = await agent.EnrollAsync(new() { Platform = platform, Nonce = nonce });
        Assert.Equal(HttpStatusCode.Unauthorized, replay.Status); errors.Add(replay.Text);
        await agent.StartSessionAsync();
        var invalid = NativePlatformData.Batch(agent, platform, "native", 1);
        invalid["observations"]![0]!["evidence"]!["invalidField"] = true;
        var rejected = await agent.SubmitAsync(invalid);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, rejected.Status); errors.Add(rejected.Text);
        Assert.Empty(await NativePlatformData.HashesAsync(host));
        Assert.Equal(0, (await host.DeviceAsync(agent.DeviceId!.Value)).LastAcceptedSequence);
        var foreign = NativePlatformData.Batch(agent, platform == "windows" ? "macos" : "windows", "native", 1);
        var wrongPlatform = await agent.SubmitAsync(foreign);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, wrongPlatform.Status); errors.Add(wrongPlatform.Text);
        Assert.Empty(await NativePlatformData.HashesAsync(host));
        var good = NativePlatformData.Batch(agent, platform, "native", 1);
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(good)).Status);
        var before = await NativePlatformData.HashesAsync(host);
        var conflict = good.DeepClone().AsObject(); conflict["agentVersion"] = "0.3.4";
        var mismatch = await agent.SubmitAsync(conflict);
        Assert.Equal(HttpStatusCode.Conflict, mismatch.Status); errors.Add(mismatch.Text);
        Assert.Equal(before.Count, (await NativePlatformData.HashesAsync(host)).Count);
        var oldToken = agent.Token;
        host.Clock.Set(host.Clock.GetUtcNow().AddHours(2));
        var expired = await agent.SubmitAsync(NativePlatformData.Batch(agent, platform, "latest", 2), token: oldToken);
        Assert.Equal(HttpStatusCode.Unauthorized, expired.Status); errors.Add(expired.Text);
        await agent.StartSessionAsync();
        Assert.Equal(HttpStatusCode.OK, (await agent.SubmitAsync(NativePlatformData.Batch(agent, platform, "latest", 2))).Status);
        // A second tenant uses its own real database scope in the same API instance.
        await host.MoveToAsync(host.Clock.GetUtcNow());
        var org = await host.Admin.PostAsync("/api/v1/organizations", new { name = "SECOND LAB", timezone = "Europe/Oslo", reportLanguage = "nb" });
        Assert.Equal(HttpStatusCode.Created, org.Status);
        var secondId = org.Body.GetProperty("id").GetGuid();
        var key = await host.Admin.PostAsync($"/api/v1/organizations/{secondId}/enrollment-keys", new { label = "LAB" });
        Assert.Equal(HttpStatusCode.Created, key.Status);
        using var second = new FakeAgent(host.Factory, key.Body.GetProperty("enrollmentKey").GetString()!, displayName: "SECOND LAB");
        await second.EnrollOkAsync(new() { Platform = platform });
        var crossed = await agent.SessionAsync(deviceId: second.DeviceId);
        Assert.Equal(HttpStatusCode.Unauthorized, crossed.Status); errors.Add(crossed.Text);
        await second.StartSessionAsync();
        var foreignIdentity = await second.SubmitAsync(NativePlatformData.Batch(agent, platform, "latest", 3));
        Assert.Equal(HttpStatusCode.Conflict, foreignIdentity.Status); errors.Add(foreignIdentity.Text);
        Assert.True(!errors.Concat(host.Factory.Logs.Entries.Select(e => e.Message))
            .Any(text => text.Contains(oldToken!, StringComparison.Ordinal)), "An expired synthetic token appeared in laboratory output");
        NativePlatformData.NoSecrets(host, agent, errors.ToArray());
        NativePlatformData.NoSecrets(host, second, errors.ToArray());
        NativePlatformData.Receipt(platform + "-security", new { passed = true, rejectedCases = 9,
            signature = true, platformBinding = true, nonceReplay = true, malformedAtomic = true,
            crossPlatform = true, idempotency = true, expiredSession = true, crossTenantKey = true,
            crossTenantFingerprint = true, secretMatches = 0 });
    }
}
