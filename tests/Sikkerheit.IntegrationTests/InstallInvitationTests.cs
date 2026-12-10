using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Installation;
using Sikkerheit.IntegrationTests.Infrastructure;

namespace Sikkerheit.IntegrationTests;

/// <summary>
/// Install invitations (2026-12-02): the technician adds an employee of an Atera customer, the employee opens the
/// personal link without signing in and downloads the customer's installer, and the computer that Atera registers next
/// is bound to the invitation. Wrong, revoked and expired links show nothing of the invitation.
/// </summary>
public sealed class InstallInvitationTests(PostgresFixture postgres) : IAsyncDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly string _root = Path.Combine(Path.GetTempPath(), "sikkerheit-tests", Guid.NewGuid().ToString("N"));
    private readonly List<object> _agents = [];
    private readonly byte[] _installer = RandomBytes(4096);

    private sealed class FakeAtera(Func<object[]> agents) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(new { items = agents(), page = 1, totalPages = 1 }), Encoding.UTF8, "application/json"),
            });
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Sikkerheit.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("repository root not found");
    }

    private static byte[] RandomBytes(int count) => System.Security.Cryptography.RandomNumberGenerator.GetBytes(count);

    private async Task<ApiFactory> StartAsync()
    {
        var folder = Directory.CreateDirectory(Path.Combine(_root, "installation", "sogn-elektro")).FullName;
        await File.WriteAllTextAsync(Path.Combine(folder, "campaign.json"), """
            {"name":"Sogn Elektro AS","ateraCustomerId":58,"ateraFolderName":"Arbeidsstasjoner","installer":"setup_Sogn_Elektro.msi","linkDays":14}
            """, Ct);
        await File.WriteAllBytesAsync(Path.Combine(folder, "setup_Sogn_Elektro.msi"), _installer, Ct);
        var key = Path.Combine(_root, "atera-key");
        await File.WriteAllTextAsync(key, "synthetic-token-only-not-a-live-key", Ct);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var factory = await ApiFactory.CreateAsync(postgres);
        factory.Settings["InstallInvitations:Directory"] = Path.Combine(_root, "installation");
        factory.Settings["InstallInvitations:CheckSeconds"] = "3600";
        factory.Settings["AteraInventory:ApiKeyFile"] = key;
        var atera = new FakeAtera(() => { lock (_agents) return _agents.ToArray(); });
        factory.ConfigureExtraServices = services =>
            services.AddHttpClient<AteraInventoryClient>().ConfigurePrimaryHttpMessageHandler(() => atera);
        return factory;
    }

    private static InstallInvitationWorker Worker(ApiFactory factory) =>
        factory.Services.GetServices<IHostedService>().OfType<InstallInvitationWorker>().Single();

    private static string Stamp(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");

    private static async Task<(Guid Id, string Token)> InviteAsync(StaffClient staff, string name, string email)
    {
        var created = await staff.PostAsync("/api/v1/installation/sogn-elektro/invitations", new { displayName = name, email });
        Assert.Equal(HttpStatusCode.Created, created.Status);
        return (created.Body.GetProperty("invitation").GetProperty("id").GetGuid(), created.Body.GetProperty("token").GetString()!);
    }

    private static async Task<JsonElement> InvitationAsync(StaffClient staff, Guid id)
    {
        var list = await staff.GetAsync("/api/v1/installation");
        Assert.Equal(HttpStatusCode.OK, list.Status);
        return list.Body.GetProperty("campaigns")[0].GetProperty("invitations").EnumerateArray()
            .Single(i => i.GetProperty("id").GetGuid() == id);
    }

    [Fact]
    public async Task An_employee_downloads_from_the_link_and_the_next_new_atera_computer_is_bound_to_the_invitation()
    {
        await using var factory = await StartAsync();
        var technician = await StaffClient.SignInAsync(factory, "Technician");
        var before = factory.Clock.GetUtcNow();
        lock (_agents) _agents.Add(new { AgentID = 700, CustomerID = 58, MachineName = "OLD-PC", Created = Stamp(before.AddDays(-30)) });

        var (id, token) = await InviteAsync(technician, "Kari Nordvik", "kari@example.no");
        Assert.Equal(InstallInvitations.TokenLength, token.Length);
        Assert.Equal("sent", (await InvitationAsync(technician, id)).GetProperty("state").GetString());

        var employee = StaffClient.Anonymous(factory);
        using (var page = await employee.GetAsync($"/i/{token}", Ct))
        {
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            var html = await page.Content.ReadAsStringAsync(Ct);
            Assert.Contains("Hei, Kari!", html);
            Assert.Contains("Sogn Elektro AS", html);
            Assert.Equal(InvitePublic.PagePolicy, page.Headers.GetValues("Content-Security-Policy").Single());
            Assert.Equal("no-referrer", page.Headers.GetValues("Referrer-Policy").Single());
            Assert.Contains("<img src=\"/i/assets/vardahei-logo.png\" alt=\"Vardahei IT\"", html);
        }
        using (var logo = await employee.GetAsync("/i/assets/vardahei-logo.png", Ct))
        {
            Assert.Equal("image/png", logo.Content.Headers.ContentType!.MediaType);
            Assert.Equal(await File.ReadAllBytesAsync(Path.Combine(RepoRoot(), "src/Portal/src/assets/vardahei-logo.png"), Ct),
                await logo.Content.ReadAsByteArrayAsync(Ct));
        }
        Assert.Equal("opened", (await InvitationAsync(technician, id)).GetProperty("state").GetString());

        using (var file = await employee.GetAsync($"/i/{token}/fil", Ct))
        {
            Assert.Equal(HttpStatusCode.OK, file.StatusCode);
            Assert.Equal(_installer, await file.Content.ReadAsByteArrayAsync(Ct));
            Assert.Contains("setup_Sogn_Elektro.msi", file.Content.Headers.ContentDisposition!.ToString());
        }
        var status = JsonDocument.Parse(await employee.GetStringAsync($"/i/{token}/status", Ct)).RootElement;
        Assert.Equal("downloaded", status.GetProperty("state").GetString());

        // A computer older than the invitation is never a candidate; the one that registers after the download binds.
        lock (_agents) _agents.Add(new { AgentID = 925, CustomerID = 58, MachineName = "OPTIPLEX7040", Created = Stamp(factory.Clock.GetUtcNow().AddMinutes(1)) });
        Assert.Equal(1, await Worker(factory).RunOnceAsync(Ct));
        status = JsonDocument.Parse(await employee.GetStringAsync($"/i/{token}/status", Ct)).RootElement;
        Assert.Equal("installed", status.GetProperty("state").GetString());
        Assert.Equal("OPTIPLEX7040", status.GetProperty("machineName").GetString());
        var invitation = await InvitationAsync(technician, id);
        Assert.Equal("automatic", invitation.GetProperty("matchMethod").GetString());
        Assert.Equal(925, invitation.GetProperty("ateraAgentId").GetInt64());
        var campaign = (await technician.GetAsync("/api/v1/installation")).Body.GetProperty("campaigns")[0];
        Assert.Equal(0, campaign.GetProperty("unmatchedAgents").GetArrayLength());
        Assert.Contains("Ferdig", await employee.GetStringAsync($"/i/{token}", Ct));
    }

    [Fact]
    public async Task Two_downloads_and_two_computers_wait_for_the_technician_who_binds_one_by_hand()
    {
        await using var factory = await StartAsync();
        var technician = await StaffClient.SignInAsync(factory, "Technician");
        var (first, firstToken) = await InviteAsync(technician, "Ola Haugen", "ola@example.no");
        var (_, secondToken) = await InviteAsync(technician, "Per Lunde", "per@example.no");
        var employee = StaffClient.Anonymous(factory);
        (await employee.GetAsync($"/i/{firstToken}/fil", Ct)).Dispose();
        (await employee.GetAsync($"/i/{secondToken}/fil", Ct)).Dispose();
        var now = factory.Clock.GetUtcNow();
        lock (_agents)
        {
            _agents.Add(new { AgentID = 801, CustomerID = 58, MachineName = "LAPTOP-A", Created = Stamp(now.AddMinutes(1)) });
            _agents.Add(new { AgentID = 802, CustomerID = 58, MachineName = "LAPTOP-B", Created = Stamp(now.AddMinutes(2)) });
        }
        Assert.Equal(0, await Worker(factory).RunOnceAsync(Ct));
        var campaign = (await technician.GetAsync("/api/v1/installation")).Body.GetProperty("campaigns")[0];
        Assert.Equal(2, campaign.GetProperty("unmatchedAgents").GetArrayLength());

        Assert.Equal(HttpStatusCode.NoContent, (await technician.PostAsync($"/api/v1/installation/invitations/{first}/bind", new { ateraAgentId = 802 })).Status);
        var invitation = await InvitationAsync(technician, first);
        Assert.Equal("installed", invitation.GetProperty("state").GetString());
        Assert.Equal("manual", invitation.GetProperty("matchMethod").GetString());
        Assert.Equal("LAPTOP-B", invitation.GetProperty("machineName").GetString());
        // The bound computer is no longer offered, and a computer the campaign never saw cannot be bound.
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await technician.PostAsync(
            $"/api/v1/installation/invitations/{first}/bind", new { ateraAgentId = 801 })).Status);
        campaign = (await technician.GetAsync("/api/v1/installation")).Body.GetProperty("campaigns")[0];
        Assert.Equal(801, campaign.GetProperty("unmatchedAgents")[0].GetProperty("ateraAgentId").GetInt64());
    }

    [Fact]
    public async Task Wrong_revoked_replaced_and_expired_links_reveal_nothing_and_only_technicians_manage_invitations()
    {
        await using var factory = await StartAsync();
        var technician = await StaffClient.SignInAsync(factory, "Technician");
        var reader = await StaffClient.SignInAsync(factory, "Reader");
        var employee = StaffClient.Anonymous(factory);

        Assert.Equal(HttpStatusCode.Unauthorized, (await employee.GetAsync("/api/v1/installation", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await reader.GetAsync("/api/v1/installation")).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await reader.PostAsync("/api/v1/installation/sogn-elektro/invitations",
            new { displayName = "X", email = "x@example.no" })).Status);
        Assert.Equal("csrf_failed", (await technician.PostAsync("/api/v1/installation/sogn-elektro/invitations",
            new { displayName = "X", email = "x@example.no" }, csrf: false)).Code);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await technician.PostAsync("/api/v1/installation/sogn-elektro/invitations",
            new { displayName = "X", email = "not-an-address" })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await technician.PostAsync("/api/v1/installation/no-such/invitations",
            new { displayName = "X", email = "x@example.no" })).Status);

        var (id, token) = await InviteAsync(technician, "Sigrid Bakke", "sigrid@example.no");
        foreach (var wrong in new[] { "short", new string('A', 43), token[..42] + (token[42] == 'A' ? 'B' : 'A') })
        {
            using var page = await employee.GetAsync($"/i/{wrong}", Ct);
            Assert.Equal(HttpStatusCode.NotFound, page.StatusCode);
            Assert.DoesNotContain("Sigrid", await page.Content.ReadAsStringAsync(Ct));
        }

        Assert.Equal(HttpStatusCode.NoContent, (await employee.PostAsync($"/i/{token}/hjelp",
            new StringContent("""{"reason":"admin_password"}""", Encoding.UTF8, "application/json"), Ct)).StatusCode);
        var invitation = await InvitationAsync(technician, id);
        Assert.Equal("help", invitation.GetProperty("state").GetString());
        Assert.Equal("admin_password", invitation.GetProperty("helpReason").GetString());

        // A new link replaces the old one; a revoke closes the link until a new one is issued.
        var renewed = await technician.PostAsync($"/api/v1/installation/invitations/{id}/link", new { });
        var newToken = renewed.Body.GetProperty("token").GetString()!;
        Assert.Equal(HttpStatusCode.NotFound, (await employee.GetAsync($"/i/{token}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await employee.GetAsync($"/i/{newToken}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await technician.PostAsync($"/api/v1/installation/invitations/{id}/revoke", new { })).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await employee.GetAsync($"/i/{newToken}/fil", Ct)).StatusCode);
        Assert.Equal("revoked", (await InvitationAsync(technician, id)).GetProperty("state").GetString());

        var (_, later) = await InviteAsync(technician, "Erik Strand", "erik@example.no");
        Assert.Equal(HttpStatusCode.NoContent, (await technician.SendAsync(HttpMethod.Delete, $"/api/v1/installation/invitations/{id}", null, null)).Status);
        Assert.Equal(1, (await technician.GetAsync("/api/v1/installation")).Body.GetProperty("campaigns")[0].GetProperty("invitations").GetArrayLength());

        // After the campaign's 14 days the link only says that it has expired.
        factory.Clock.Set(factory.Clock.GetUtcNow().AddDays(15));
        using (var expired = await employee.GetAsync($"/i/{later}", Ct))
        {
            Assert.Equal(HttpStatusCode.Gone, expired.StatusCode);
            Assert.Contains("Lenkja gjaldt til", await expired.Content.ReadAsStringAsync(Ct));
        }
        Assert.Equal(HttpStatusCode.NotFound, (await employee.GetAsync($"/i/{later}/fil", Ct)).StatusCode);
    }

    [Fact]
    public async Task A_list_loaded_in_advance_waits_as_not_sent_and_its_link_and_validity_start_when_it_is_sent()
    {
        await using var factory = await StartAsync();
        var technician = await StaffClient.SignInAsync(factory, "Technician");
        var created = await technician.PostAsync("/api/v1/installation/sogn-elektro/invitations",
            new { displayName = "Tor Olav Kvam", email = "torolav@example.no", phone = "+47 951 53 368", draft = true });
        Assert.Equal(HttpStatusCode.Created, created.Status);
        Assert.Equal(JsonValueKind.Null, created.Body.GetProperty("token").ValueKind);
        var id = created.Body.GetProperty("invitation").GetProperty("id").GetGuid();
        var draft = await InvitationAsync(technician, id);
        Assert.Equal("draft", draft.GetProperty("state").GetString());
        Assert.Equal(JsonValueKind.Null, draft.GetProperty("expiresAt").ValueKind);
        Assert.Equal(0, await Worker(factory).RunOnceAsync(Ct));

        // Two days later the technician sends it: the 14 days start now, not when the list was loaded.
        factory.Clock.Set(factory.Clock.GetUtcNow().AddDays(2));
        technician = await StaffClient.SignInAsync(factory, "Technician");
        var sent = await technician.PostAsync($"/api/v1/installation/invitations/{id}/link", new { });
        Assert.Equal(HttpStatusCode.OK, sent.Status);
        var token = sent.Body.GetProperty("token").GetString()!;
        var invitation = await InvitationAsync(technician, id);
        Assert.Equal("sent", invitation.GetProperty("state").GetString());
        Assert.True(invitation.GetProperty("expiresAt").GetDateTimeOffset() > factory.Clock.GetUtcNow().AddDays(13));
        Assert.Equal(HttpStatusCode.OK, (await StaffClient.Anonymous(factory).GetAsync($"/i/{token}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.UnprocessableEntity, (await technician.PostAsync("/api/v1/installation/sogn-elektro/invitations",
            new { displayName = "X", email = "x@example.no", draft = "yes" })).Status);
    }

    [Fact]
    public async Task The_short_code_from_an_sms_opens_the_same_page_and_wrong_codes_run_out_of_tries_without_closing_the_long_link()
    {
        await using var factory = await StartAsync();
        var technician = await StaffClient.SignInAsync(factory, "Technician");
        var created = await technician.PostAsync("/api/v1/installation/sogn-elektro/invitations", new { displayName = "Gaute Tufte", email = "gaute@example.no" });
        var id = created.Body.GetProperty("invitation").GetProperty("id").GetGuid();
        var token = created.Body.GetProperty("token").GetString()!;
        var code = created.Body.GetProperty("shortCode").GetString()!;
        Assert.Matches("^[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}$", code);
        var employee = StaffClient.Anonymous(factory);

        // Typed from the SMS in lower case and without the dash: the page links its download and status to the code.
        using (var page = await employee.GetAsync($"/k/{code.Replace("-", "").ToLowerInvariant()}", Ct))
        {
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            var html = await page.Content.ReadAsStringAsync(Ct);
            Assert.Contains($"data-base=\"/k/{code}\"", html);
            Assert.Contains($"href=\"/k/{code}/fil\"", html);
        }
        using (var file = await employee.GetAsync($"/k/{code}/fil", Ct)) Assert.Equal(_installer, await file.Content.ReadAsByteArrayAsync(Ct));
        Assert.Equal("downloaded", JsonDocument.Parse(await employee.GetStringAsync($"/k/{code}/status", Ct)).RootElement.GetProperty("state").GetString());

        // A new link replaces the code as well.
        var renewed = await technician.PostAsync($"/api/v1/installation/invitations/{id}/link", new { });
        var newCode = renewed.Body.GetProperty("shortCode").GetString()!;
        token = renewed.Body.GetProperty("token").GetString()!;
        Assert.NotEqual(code, newCode);
        using (var old = await employee.GetAsync($"/k/{code}", Ct))
        {
            Assert.Equal(HttpStatusCode.NotFound, old.StatusCode);
            Assert.Contains("Koden er ikkje gyldig", await old.Content.ReadAsStringAsync(Ct));
        }

        // Wrong codes use up the hour's budget of the address; then even the right code waits, the long link does not.
        var tries = 1;
        HttpStatusCode status;
        do { using var wrong = await employee.GetAsync("/k/ZZZZ-ZZZ" + (tries % 9 + 2), Ct); status = wrong.StatusCode; tries++; }
        while (status == HttpStatusCode.NotFound && tries < 100);
        Assert.Equal(HttpStatusCode.TooManyRequests, status);
        // The replaced code above was the first miss: 29 more wrong codes answer 404, the next one 429.
        Assert.Equal(InstallCodeLimits.MissesPerAddressPerHour, tries - 1);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await employee.GetAsync($"/k/{newCode}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await employee.GetAsync($"/i/{token}", Ct)).StatusCode);
    }

    public ValueTask DisposeAsync()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        return ValueTask.CompletedTask;
    }
}
