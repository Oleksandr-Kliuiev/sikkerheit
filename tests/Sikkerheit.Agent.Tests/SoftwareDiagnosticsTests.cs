using System.Text.Json.Nodes;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class SoftwareDiagnosticsTests
{
    [Fact]
    public void ExportPreservesPartialInventoryAndDoesNotInventDeviceBinding()
    {
        var evidence = SoftwareInventoryEvidence.Create([], false);
        var report = SoftwareDiagnosticsCommand.Build(evidence, "collected", null, DateTimeOffset.UtcNow);
        Assert.False(report["identityBound"]!.GetValue<bool>());
        Assert.False(report["allUserProfilesCovered"]!.GetValue<bool>());
        Assert.False(report["evidence"]!["complete"]!.GetValue<bool>());
        evidence["complete"] = true;
        Assert.False(report["evidence"]!["complete"]!.GetValue<bool>());
        Assert.Equal("WIN-015", report["checkId"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("unavailable", "native_windows_64_required")]
    [InlineData("error", "software_inventory_failed")]
    public void FailedReadHasNoEvidence(string status, string reason)
    {
        var report = SoftwareDiagnosticsCommand.Build(null, status, reason, DateTimeOffset.UtcNow);
        Assert.Null(report["evidence"]);
        Assert.Equal(status, report["collectionStatus"]!.GetValue<string>());
    }

    [Fact]
    public void FailureCannotBecomeCollectedOrContainAnExceptionMessage()
    {
        Assert.Throws<ArgumentException>(() => SoftwareDiagnosticsCommand.Build(null, "collected", null, DateTimeOffset.UtcNow));
        Assert.Throws<ArgumentException>(() => SoftwareDiagnosticsCommand.Build(new JsonObject(), "error", "software_inventory_failed", DateTimeOffset.UtcNow));
        Assert.Throws<ArgumentException>(() => SoftwareDiagnosticsCommand.Build(null, "error", "arbitrary-private-path", DateTimeOffset.UtcNow));
    }
}
