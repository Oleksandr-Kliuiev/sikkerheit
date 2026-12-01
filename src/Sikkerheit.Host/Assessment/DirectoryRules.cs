using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Host.Assessment;

/// <summary>One account of the SYS-011/SYS-012 facts: kind, state and dates, without a name.</summary>
public sealed record DirectoryAccount(string Kind, bool Enabled, DateTimeOffset? LastLogonAt, DateTimeOffset? CreatedAt, bool Privileged);

/// <summary>SYS-011 (stale accounts) and SYS-012 (domain administrators), 03 «Правило SYS-011 и SYS-012».</summary>
public static class DirectoryRules
{
    /// <summary>
    /// An enabled account without a sign-in for longer than inactiveDays. An account created later than that and not yet used
    /// is new, not stale; one without a creation date and without a sign-in is stale.
    /// </summary>
    public static bool Stale(DirectoryAccount account, int inactiveDays, DateTimeOffset now)
    {
        if (!account.Enabled) return false;
        var limit = now - TimeSpan.FromDays(inactiveDays);
        if (account.LastLogonAt is { } logon) return logon < limit;
        return account.CreatedAt is not { } created || created < limit;
    }

    public static RuleOutcome Evaluate(string checkId, JsonElement e, JsonElement p, DateTimeOffset now)
    {
        if (!e.GetProperty("complete").GetBoolean()) return RuleOutcome.Unknown("partial_data", "assurance.unknown");
        var accounts = e.GetProperty("accounts").EnumerateArray().Select(row => new DirectoryAccount(row.GetProperty("kind").GetString()!,
            row.GetProperty("enabled").GetBoolean(), Time(row, "lastLogonAt"), Time(row, "createdAt"), row.GetProperty("privileged").GetBoolean()))
            .ToArray();
        int count;
        bool failed;
        if (checkId == "SYS-011")
        {
            var computers = p.GetProperty("includeComputers").GetBoolean();
            count = accounts.Count(a => (a.Kind == "user" || computers) && Stale(a, p.GetProperty("inactiveDays").GetInt32(), now));
            failed = count > p.GetProperty("maxStaleAccounts").GetInt32();
        }
        else
        {
            count = accounts.Count(a => a.Kind == "user" && a.Enabled && a.Privileged);
            failed = count > p.GetProperty("maxDomainAdmins").GetInt32();
        }
        var arguments = new Dictionary<string, string> { ["count"] = count.ToString(CultureInfo.InvariantCulture) };
        return failed ? RuleOutcome.Fail("warning", checkId == "SYS-011" ? "directory.stale" : "directory.admins", arguments)
            : RuleOutcome.Pass(checkId == "SYS-011" ? "directory.stale_ok" : "directory.admins_ok", arguments);
    }

    private static DateTimeOffset? Time(JsonElement row, string field) =>
        row.GetProperty(field).ValueKind == JsonValueKind.String ? row.GetProperty(field).GetDateTimeOffset() : null;
}
