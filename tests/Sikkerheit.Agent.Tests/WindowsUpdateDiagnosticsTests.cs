using System.Text.Json;
using Sikkerheit.Agent.Collectors.Updates;
using Sikkerheit.Agent.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class WindowsUpdateDiagnosticsTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 26, 8, 0, 0, TimeSpan.Zero);
    private static MissingUpdate Update(int index = 1) => new($"00000000-0000-4000-8000-{index:000000000000}", 1,
        "Synthetic update", ["1234567"], "important", ["security_updates"], false, false, "can_request");
    private static UpdateSearchSnapshot Snapshot(params MissingUpdate[] updates) =>
        new("succeeded", updates.Length, 0, true, false, updates, false, Now.AddDays(-2), false, null);

    [Fact]
    public void Empty_cached_search_never_claims_that_windows_is_current()
    {
        var report = UpdateDiagnostics.Build(Snapshot(), false, Now);
        Assert.True(report.SearchComplete);
        Assert.False(report.SourceFreshnessVerified);
        Assert.Equal("unknown", report.AssessmentStatus);
        Assert.Empty(report.Updates);
        Assert.Equal(2, UpdateDiagnosticsCommand.ExitCode(report));
        Assert.Contains("cached_zero_not_fresh", report.DataQualityReasons);
    }

    [Fact]
    public void Online_empty_result_is_limited_to_the_selected_source_and_scope()
    {
        var report = UpdateDiagnostics.Build(Snapshot(), true, Now);
        Assert.True(report.SourceFreshnessVerified);
        Assert.Equal("no_updates_in_selected_source", report.AssessmentStatus);
        Assert.Contains("IsHidden=0", report.SearchCriteria);
        Assert.Contains("Type='Software'", report.SearchCriteria);
        Assert.Contains(report.Limitations, value => value.Contains("ESU", StringComparison.Ordinal));
        Assert.Equal(0, UpdateDiagnosticsCommand.ExitCode(report));
    }

    [Theory]
    [InlineData(false, "updates_reported_cached")]
    [InlineData(true, "updates_reported_online")]
    public void Applicable_updates_preserve_ids_kbs_and_classification(bool online, string expected)
    {
        var report = UpdateDiagnostics.Build(Snapshot(Update()), online, Now);
        Assert.Equal(expected, report.AssessmentStatus);
        Assert.Equal(1, report.ReportedUpdateCount);
        Assert.Equal(1, report.InspectedSecurityUpdateCount);
        Assert.Equal("1234567", Assert.Single(Assert.Single(report.Updates).KbArticleIds));
        Assert.Equal(online, report.SourceFreshnessVerified);
    }

    [Theory]
    [InlineData("succeeded_with_errors")]
    [InlineData("failed")]
    [InlineData("aborted")]
    [InlineData("timed_out")]
    [InlineData("unsupported")]
    public void Unsuccessful_search_never_produces_an_empty_fresh_result(string status)
    {
        var report = UpdateDiagnostics.Build(Snapshot() with { SearchStatus = status }, true, Now);
        Assert.False(report.SearchComplete);
        Assert.False(report.SourceFreshnessVerified);
        Assert.Equal("unknown", report.AssessmentStatus);
    }

    [Fact]
    public void Partial_success_preserves_known_rows_without_full_freshness_claim()
    {
        var report = UpdateDiagnostics.Build(Snapshot(Update()) with { SearchStatus = "succeeded_with_errors" }, true, Now);
        Assert.Equal("updates_reported_partial", report.AssessmentStatus);
        Assert.NotEmpty(report.DataQualityReasons);
        Assert.Single(report.Updates);
        Assert.False(report.SourceFreshnessVerified);
    }

    [Theory]
    [InlineData(1, true, false, 1)]
    [InlineData(0, false, false, 1)]
    [InlineData(0, true, true, 1)]
    [InlineData(0, true, false, 2)]
    public void Warnings_metadata_loss_truncation_or_count_mismatch_prevent_completeness(int warnings, bool metadata, bool truncated, int count)
    {
        var snapshot = Snapshot(Update()) with { WarningCount = warnings, MetadataComplete = metadata, Truncated = truncated, ReportedCount = count };
        var report = UpdateDiagnostics.Build(snapshot, true, Now);
        Assert.False(report.SearchComplete);
        Assert.False(report.SourceFreshnessVerified);
        Assert.Equal("updates_reported_partial", report.AssessmentStatus);
    }

    [Fact]
    public void Counters_come_from_inspected_rows_and_do_not_guess_the_unread_tail()
    {
        var rows = Enumerable.Range(1, UpdateDiagnostics.MaximumUpdates).Select(Update).ToArray();
        var report = UpdateDiagnostics.Build(Snapshot(rows) with { Truncated = true, ReportedCount = 999 }, false, Now);
        Assert.Equal(999, report.ReportedUpdateCount);
        Assert.Equal(200, report.InspectedSecurityUpdateCount);
        Assert.True(report.Truncated);
        Assert.False(report.SearchComplete);
    }

    [Fact]
    public void Failed_search_does_not_present_its_stale_rows_as_current_updates()
    {
        var report = UpdateDiagnostics.Build(Snapshot(Update()) with { SearchStatus = "failed" }, false, Now);
        Assert.Empty(report.Updates);
        Assert.Equal("unknown", report.AssessmentStatus);
    }

    [Fact]
    public void Duplicate_or_invalid_identity_fails_closed()
    {
        foreach (var rows in new[] { new[] { Update(), Update() }, new[] { Update() with { UpdateId = "not-an-id" } },
                     new[] { Update() with { Revision = -1 } } })
        {
            var report = UpdateDiagnostics.Build(Snapshot(rows), true, Now);
            Assert.Equal("invalid_update_search_result", report.ErrorCode);
            Assert.Empty(report.Updates);
            Assert.False(report.SearchComplete);
        }
    }

    [Fact]
    public void Unsafe_metadata_is_not_copied_to_public_report()
    {
        foreach (var row in new[] { Update() with { Title = "SYNTHETIC-PRIVATE\0" },
                     Update() with { KbArticleIds = ["SYNTHETIC-PRIVATE"] }, Update() with { Severity = "SYNTHETIC-PRIVATE" },
                     Update() with { Classifications = ["SYNTHETIC-PRIVATE"] } })
        {
            var report = UpdateDiagnostics.Build(Snapshot(row), false, Now);
            Assert.DoesNotContain("SYNTHETIC-PRIVATE", JsonSerializer.Serialize(report));
            Assert.Empty(report.Updates);
        }
    }

    [Fact]
    public void Reboot_requirement_is_independent_of_search_success()
    {
        var report = UpdateDiagnostics.Build(UpdateDiagnostics.Failure("failed", "wua_hresult_80070005") with { RebootRequired = true }, false, Now);
        Assert.True(report.RebootRequired);
        Assert.Equal("unknown", report.AssessmentStatus);
        Assert.Equal("wua_hresult_80070005", report.ErrorCode);
    }

    [Fact]
    public void Unknown_error_codes_never_reflect_raw_worker_data()
    {
        var report = UpdateDiagnostics.Build(Snapshot() with { ErrorCode = "SYNTHETIC-PRIVATE-CANARY" }, true, Now);
        Assert.Equal("invalid_update_search_result", report.ErrorCode);
        Assert.DoesNotContain("SYNTHETIC-PRIVATE", JsonSerializer.Serialize(report));
    }

    [Fact]
    public void Unavailable_reboot_or_policy_context_is_not_invented_as_false()
    {
        var report = UpdateDiagnostics.Build(Snapshot(Update()) with { RebootRequired = null, WsusConfigured = null,
            LastAutomaticSearchSuccessAt = null }, false, Now);
        Assert.Null(report.RebootRequired);
        Assert.Null(report.WsusConfigured);
        Assert.Null(report.LastAutomaticSearchSuccessAt);
        Assert.Equal("updates_reported_cached", report.AssessmentStatus);
    }
}
