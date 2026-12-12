using System.Text.Json;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class AssessmentReasonTests
{
    private static IReadOnlyList<AssessmentReason> Causes(string check, object facts, object policy, string? basis = null) =>
        AssessmentReasons.Read(check, RuleEngine.RuleVersion, JsonSerializer.SerializeToElement(facts), basis,
            JsonSerializer.Serialize(policy), DateTimeOffset.UnixEpoch);

    [Fact]
    public void Login_reports_exact_thresholds_and_guest_is_distinct_from_password()
    {
        var login = Causes("WIN-018", new { inactivitySeconds = 901, minimumPasswordLength = 14, lockoutThreshold = 5, uacEnabled = true },
            new { maxInactivitySeconds = 900, minimumPasswordLength = 16, maxLockoutThreshold = 10, requireUac = true });
        Assert.Collection(login,
            item => Assert.Equal(("inactivitySeconds", "901", "900"), (item.Code, item.Actual, item.Required)),
            item => Assert.Equal(("minimumPasswordLength", "14", "16"), (item.Code, item.Actual, item.Required)));
        var guest = Causes("WIN-020", new { complete = true, accounts = new[] { new { disabled = false, sid = "S-1-5-21-501", passwordRequired = true } } },
            new { allowGuest = false, requirePasswords = true });
        Assert.Equal("guest", Assert.Single(guest).Code);
    }

    [Fact]
    public void Saved_arguments_win_over_inventory_and_boot_date()
    {
        var admins = Causes("WIN-008", new { members = new[] { "allowed", "extra" } }, new { },
            """{"arguments":{"members":"extra"}}""");
        Assert.Equal("extra", Assert.Single(admins).Subject);
        var restart = Causes("WIN-007", new { lastBootAt = "2026-11-01" }, new { },
            """{"arguments":{"since":"2026-11-28 09:00"}}""");
        Assert.Equal("2026-11-28 09:00", Assert.Single(restart).Actual);
        Assert.Empty(AssessmentReasons.Read("WIN-018", "historic", JsonSerializer.SerializeToElement(new { }), null, "{}", DateTimeOffset.UnixEpoch));
        Assert.Empty(AssessmentReasons.Read("WIN-008", RuleEngine.RuleVersion, null, "{}", null, DateTimeOffset.UnixEpoch));
    }
}
