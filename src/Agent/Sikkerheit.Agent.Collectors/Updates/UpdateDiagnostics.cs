using System.Globalization;
using System.Text.Json;

namespace Sikkerheit.Agent.Collectors.Updates;

public sealed record MissingUpdate(string UpdateId, int Revision, string Title, string[] KbArticleIds,
    string Severity, string[] Classifications, bool Downloaded, bool Optional, string RebootBehavior);

public sealed record UpdateSearchSnapshot(string SearchStatus, int? ReportedCount, int WarningCount,
    bool MetadataComplete, bool Truncated, MissingUpdate[] Updates, bool? RebootRequired,
    DateTimeOffset? LastAutomaticSearchSuccessAt, bool? WsusConfigured, string? ErrorCode);

/// <summary>On-demand diagnostics; this is not an agent observation or an automatic update installer.</summary>
public sealed record WindowsUpdateReport(string SchemaVersion, DateTimeOffset CapturedAt, string Mode,
    string SourceSelection, string SearchCriteria, string SearchStatus, bool SearchComplete, bool MetadataComplete,
    bool SourceFreshnessVerified, string AssessmentStatus, int? ReportedUpdateCount, int InspectedUpdateCount,
    int InspectedSecurityUpdateCount, int InspectedCriticalUpdateCount, int InspectedOptionalUpdateCount,
    int WarningCount, bool Truncated, bool? RebootRequired, DateTimeOffset? LastAutomaticSearchSuccessAt,
    bool? WsusConfigured, string[] DataQualityReasons, string? ErrorCode, MissingUpdate[] Updates, string[] Limitations);

public static class UpdateDiagnostics
{
    public const int MaximumUpdates = 200;
    public const string Criteria = "IsInstalled=0 and IsHidden=0 and Type='Software' and DeploymentAction='Installation'";
    public static JsonSerializerOptions JsonOptions { get; } = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    public static WindowsUpdateReport Build(UpdateSearchSnapshot snapshot, bool online, DateTimeOffset now)
    {
        var valid = Valid(snapshot);
        var complete = valid && snapshot.SearchStatus == "succeeded" && snapshot.WarningCount == 0
            && snapshot.MetadataComplete && !snapshot.Truncated && snapshot.ReportedCount == snapshot.Updates.Length;
        var usable = valid && snapshot.SearchStatus is "succeeded" or "succeeded_with_errors";
        var updates = usable ? snapshot.Updates : [];
        var status = updates.Length > 0 ? complete ? online ? "updates_reported_online" : "updates_reported_cached"
            : "updates_reported_partial" : complete && online ? "no_updates_in_selected_source" : "unknown";
        var reasons = new List<string>();
        if (!online) reasons.Add("cached_freshness_unverified");
        if (!valid) reasons.Add("invalid_update_search_result");
        else
        {
            if (snapshot.SearchStatus != "succeeded") reasons.Add("search_not_fully_successful");
            if (snapshot.WarningCount > 0) reasons.Add("search_warnings_present");
            if (!snapshot.MetadataComplete) reasons.Add("update_metadata_incomplete");
            if (snapshot.Truncated) reasons.Add("update_list_truncated");
            if (snapshot.ReportedCount != snapshot.Updates.Length) reasons.Add("uninspected_updates_remaining");
            if (complete && !online && snapshot.ReportedCount == 0) reasons.Add("cached_zero_not_fresh");
        }
        return new WindowsUpdateReport("sikkerheit-windows-update-diagnostic-v1", now, online ? "online" : "cached",
            "default_configured_service", Criteria, valid ? snapshot.SearchStatus : "failed", complete, valid && snapshot.MetadataComplete, online && complete,
            status, valid ? snapshot.ReportedCount : null, updates.Length,
            updates.Count(update => update.Classifications.Contains("security_updates", StringComparer.Ordinal)),
            updates.Count(update => update.Classifications.Contains("critical_updates", StringComparer.Ordinal)),
            updates.Count(update => update.Optional), valid ? snapshot.WarningCount : 0, valid && snapshot.Truncated,
            snapshot.RebootRequired, snapshot.LastAutomaticSearchSuccessAt, snapshot.WsusConfigured, reasons.ToArray(),
            valid ? snapshot.ErrorCode : "invalid_update_search_result", updates,
            ["Cached search does not verify freshness; zero cached results never establish that Windows is current.",
             "Scope: non-hidden, non-installed software updates offered by the configured default WUA source; drivers and hidden updates are excluded.",
             "Source policy, WSUS approvals, product support/ESU and scan completeness can limit offered updates.",
             "No download, installation, hiding, EULA acceptance, source registration, policy change or reboot is performed."]);
    }

    public static UpdateSearchSnapshot Failure(string status, string code) => new(status, null, 0, false, false, [], null, null, null, code);

    private static bool Valid(UpdateSearchSnapshot snapshot)
    {
        if (!SafeErrorCode(snapshot.ErrorCode)) return false;
        if (snapshot.SearchStatus is not ("succeeded" or "succeeded_with_errors" or "failed" or "aborted" or "timed_out" or "unsupported")
            || snapshot.ReportedCount is < 0 or > 100000 || snapshot.WarningCount is < 0 or > 1000
            || snapshot.Updates.Length > MaximumUpdates || snapshot.ReportedCount is { } count && count < snapshot.Updates.Length)
            return false;
        var seen = new HashSet<(string, int)>();
        foreach (var update in snapshot.Updates)
        {
            if (!Guid.TryParseExact(update.UpdateId, "D", out var id) || id == Guid.Empty || update.Revision < 0
                || !seen.Add((id.ToString(), update.Revision)) || !SafeText(update.Title, 300)
                || update.KbArticleIds.Length > 16 || update.KbArticleIds.Any(kb => kb.Length is < 3 or > 12 || kb.Any(c => c is < '0' or > '9'))
                || update.Severity is not ("critical" or "important" or "moderate" or "low" or "unrated")
                || update.RebootBehavior is not ("never" or "always" or "can_request" or "unknown")
                || update.Classifications.Length > 16 || update.Classifications.Any(value => value is not
                    ("security_updates" or "critical_updates" or "definitions" or "update_rollups" or "upgrades" or "feature_packs" or "other")))
                return false;
        }
        return true;
    }

    private static bool SafeText(string value, int limit) => value.Length is > 0 && value.Length <= limit
        && !value.Any(c => char.GetUnicodeCategory(c) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate);

    private static bool SafeErrorCode(string? code) => code is null or "windows_required" or "native_windows_64_required"
        or "wua_search_not_successful" or "wua_metadata_unavailable" or "wua_reader_failed" or "wua_search_timeout"
        or "invalid_update_diagnostic_worker_result" or "update_diagnostic_worker_failed" or "invalid_update_search_result"
        || code.StartsWith("wua_hresult_", StringComparison.Ordinal) && code.Length == 20
            && code[12..].All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}
