using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Runtime;
using Sikkerheit.Agent.Collectors.Windows;
using Sikkerheit.Agent.Windows;
using Sikkerheit.Agent.Config;
using Sikkerheit.Agent.Scan;
using Sikkerheit.Contracts;

namespace Sikkerheit.Agent.Tests;

/// <summary>Opt-in native evidence, written only to a new protected lab directory. Never changes Windows settings.</summary>
public sealed class WindowsLabEvidenceTests
{
    public static bool Enabled => OperatingSystem.IsWindows()
        && Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_LAB_DIRECTORY") is not null;

    [Fact(SkipUnless = nameof(Enabled), Skip = "Explicit native LocalSystem lab only")]
    [SupportedOSPlatform("windows")]
    public async Task Native_collectors_match_the_schema_without_silent_guard_replacements()
    {
        Assert.Equal("S-1-5-18", WindowsIdentity.GetCurrent().User!.Value);
        var root = Path.GetFullPath(Environment.GetEnvironmentVariable("SIKKERHEIT_WINDOWS_LAB_DIRECTORY")!);
        Assert.StartsWith(@"C:\ProgramData\SikkerheitLabAccess\pipeline-", root, StringComparison.OrdinalIgnoreCase);
        Assert.True(Directory.Exists(root));
        var readers = WindowsReaderFactory.Create();
        var volume = readers.OsVolume.Resolve();
        Assert.NotNull(volume);
        var started = DateTimeOffset.UtcNow;
        var runner = new CollectorRunner();
        var items = await runner.RunAsync(CollectorSet.Create(readers, WindowsEventFacts.Read),
            new CollectionContext(started, volume, TestContext.Current.CancellationToken), CollectorLimits.Default);
        var completed = DateTimeOffset.UtcNow;
        var schemas = new ContractSchemas();
        var config = new AgentConfiguration(1, 1, AgentPlatforms.Checks("windows").ToArray(),
            24, 4, 0, 262144, 104857600, 7, 0, null, "0.3.3", null, completed);
        var built = new ScanBatchBuilder(schemas, NullLogger<ScanBatchBuilder>.Instance).Build(config, items,
            volume, new string('a', 64), "0.3.3", 1, started, completed, null);
        Assert.NotNull(built);
        var batch = JsonNode.Parse(built.Body)!.AsObject();
        var observations = batch["observations"]!.AsArray();
        var replacements = new List<string>();
        foreach (var item in items)
        {
            var row = observations.Single(o => o!["checkId"]!.GetValue<string>() == item.Collector.CheckId)!;
            if (item.Outcome.IsCollected && row["collectionStatus"]!.GetValue<string>() != "collected")
                replacements.Add(item.Collector.CheckId);
        }
        var result = new
        {
            startedAt = started, completedAt = completed, account = "LocalSystem",
            architecture = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
            checkCount = items.Count, abandonedCollectors = runner.AbandonedCount,
            guardReplacements = replacements, batch, settingsChanged = false,
            outcomes = items.Select(i => new { checkId = i.Collector.CheckId, collected = i.Outcome.IsCollected,
                reasonCode = i.Outcome.ReasonCode }),
        };
        var path = Path.Combine(root, "native-evidence.json");
        await using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            await JsonSerializer.SerializeAsync(output, result, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(AgentPlatforms.Checks("windows").Count(), items.Count);
        Assert.Empty(replacements);
        Assert.Equal(0, runner.AbandonedCount);
    }
}
