using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Host.Installation;

namespace Sikkerheit.UnitTests.Installation;

public sealed class InstallMatchingTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 2, 10, 0, 0, TimeSpan.Zero);

    private static InvitationRow Invitation(DateTimeOffset? downloaded, DateTimeOffset? installed = null, DateTimeOffset? revoked = null) =>
        new(Guid.NewGuid(), "sogn-elektro", "Kari", "kari@example.no", null, T0, T0, T0.AddDays(14), revoked, null, downloaded,
            downloaded is null ? 0 : 1, null, null, installed, installed is null ? null : 1, installed is null ? null : "PC", installed is null ? null : "automatic");

    [Fact]
    public void Short_link_uses_SMS_instructions_and_offer_of_help_in_both_languages()
    {
        var campaign = new InstallCampaign("demo", "Example", 1, null, "/test", "example.msi", 7, null);
        var sms = InvitePage.Active("/k/TEST-TEST", Invitation(null), campaign, T0);
        Assert.Contains("adressa frå SMS-en", sms);
        Assert.Contains("full address from the SMS", sms);
        Assert.DoesNotContain("Open the Vardahei IT e-mail", sms);
        Assert.Contains("href=\"#help\"", sms);
        Assert.Contains("id=\"status-retry\"", sms);
        Assert.Contains("Open the Vardahei IT e-mail", InvitePage.Active("/i/test", Invitation(null), campaign, T0));
    }

    private static CampaignAgentRow Agent(long id, DateTimeOffset registered) => new(id, "PC-" + id, registered);

    [Fact]
    public void A_computer_that_registers_after_the_only_download_binds()
    {
        var kari = Invitation(T0);
        var match = InstallMatching.Match([kari, Invitation(null)], [Agent(925, T0.AddMinutes(3))]);
        Assert.Equal((kari.Id, 925L), (match.Single().InvitationId, match.Single().Agent.AteraAgentId));
    }

    [Fact]
    public void Ambiguity_in_either_direction_binds_nothing()
    {
        // Two downloads in the window of one computer, and one download with two computers in its window.
        Assert.Empty(InstallMatching.Match([Invitation(T0), Invitation(T0.AddMinutes(1))], [Agent(1, T0.AddMinutes(5))]));
        Assert.Empty(InstallMatching.Match([Invitation(T0)], [Agent(1, T0.AddMinutes(5)), Agent(2, T0.AddMinutes(6))]));
    }

    [Fact]
    public void Computers_before_the_download_or_long_after_it_and_closed_invitations_never_bind()
    {
        Assert.Empty(InstallMatching.Match([Invitation(T0)], [Agent(1, T0.AddMinutes(-10))]));
        Assert.Empty(InstallMatching.Match([Invitation(T0)], [Agent(1, T0.AddDays(2))]));
        Assert.Empty(InstallMatching.Match([Invitation(T0, revoked: T0.AddMinutes(1))], [Agent(1, T0.AddMinutes(3))]));
        Assert.Empty(InstallMatching.Match([Invitation(T0, installed: T0.AddMinutes(2))], [Agent(1, T0.AddMinutes(3))]));
        Assert.Empty(InstallMatching.Match([Invitation(null)], [Agent(1, T0.AddMinutes(3))]));
    }

    [Fact]
    public void A_draft_has_no_link_until_it_is_sent_and_an_installed_computer_outranks_every_other_state()
    {
        var draft = Invitation(null) with { LinkIssuedAt = null, ExpiresAt = null };
        Assert.Equal("draft", draft.State(T0.AddDays(30)));
        Assert.Equal("revoked", (draft with { RevokedAt = T0 }).State(T0));
        Assert.Equal("expired", Invitation(null).State(T0.AddDays(15)));
        Assert.Equal("installed", Invitation(T0, installed: T0.AddMinutes(5)).State(T0.AddDays(30)));
    }

    [Fact]
    public void Tokens_are_43_url_safe_characters_and_only_their_hash_is_compared()
    {
        var token = InstallInvitations.NewToken();
        Assert.True(InstallInvitations.IsToken(token));
        Assert.NotEqual(token, InstallInvitations.NewToken());
        Assert.False(InstallInvitations.IsToken(token[..42]));
        Assert.False(InstallInvitations.IsToken(token[..42] + "/"));
        Assert.Matches("^[a-f0-9]{64}$", InstallInvitations.Hash(token));
    }

    [Fact]
    public void A_short_code_is_eight_unambiguous_symbols_typed_in_any_case_with_or_without_the_dash()
    {
        var code = InstallInvitations.NewShortCode();
        Assert.Equal(8, code.Length);
        Assert.All(code, c => Assert.Contains(c, InstallInvitations.CodeAlphabet));
        Assert.DoesNotContain(InstallInvitations.CodeAlphabet, c => c is '0' or 'O' or '1' or 'I' or 'L');
        Assert.Equal("K7MP3XQA", InstallInvitations.NormalizeCode("k7mp-3xqa"));
        Assert.Equal("K7MP3XQA", InstallInvitations.NormalizeCode(" K7MP 3XQA "));
        Assert.Null(InstallInvitations.NormalizeCode("K7MP-3XQ"));
        Assert.Null(InstallInvitations.NormalizeCode("K7MP-3XQO"));
        Assert.Equal("K7MP-3XQA", InstallInvitations.FormatCode("K7MP3XQA"));
        Assert.NotEqual(InstallInvitations.Hash("K7MP3XQA"), InstallInvitations.HashCode("K7MP3XQA"));
    }

    [Fact]
    public void A_campaign_folder_needs_a_valid_manifest_and_its_installer_file()
    {
        var root = Directory.CreateTempSubdirectory("install-campaigns").FullName;
        try
        {
            void Folder(string key, string manifest, bool installer = true)
            {
                var folder = Directory.CreateDirectory(Path.Combine(root, key)).FullName;
                File.WriteAllText(Path.Combine(folder, "campaign.json"), manifest);
                if (installer) File.WriteAllBytes(Path.Combine(folder, "setup.msi"), new byte[2048]);
            }
            Folder("sogn-elektro", """{"name":"Sogn Elektro AS","ateraCustomerId":58,"installer":"setup.msi","supportPhone":"+47 12 34 56 78"}""");
            Folder("no-file", """{"name":"X","ateraCustomerId":1,"installer":"setup.msi"}""", installer: false);
            Folder("bad-customer", """{"name":"X","ateraCustomerId":0,"installer":"setup.msi"}""");
            Folder("path-escape", """{"name":"X","ateraCustomerId":1,"installer":"../setup.msi"}""");
            Folder("Upper", """{"name":"X","ateraCustomerId":1,"installer":"setup.msi"}""");
            var campaigns = new InstallCampaigns(new InstallInvitationOptions { Directory = root }, NullLogger<InstallCampaigns>.Instance);
            var only = Assert.Single(campaigns.List());
            Assert.Equal(("sogn-elektro", 58L, 14, "+47 12 34 56 78"), (only.Key, only.AteraCustomerId, only.LinkDays, only.SupportPhone));
            Assert.Null(campaigns.Find("../sogn-elektro"));
            Assert.Null(campaigns.Find("no-file"));
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
