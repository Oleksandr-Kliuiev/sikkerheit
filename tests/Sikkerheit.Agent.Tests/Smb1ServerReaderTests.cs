using Sikkerheit.Agent.Collectors;
using Sikkerheit.Agent.Collectors.Windows;

namespace Sikkerheit.Agent.Tests;

public sealed class Smb1ServerReaderTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Successful_getter_preserves_the_explicit_boolean(bool enabled)
    {
        var calls = 0;
        var reader = new Smb1ServerReader(() => { calls++; return new(0u, true, enabled); });
        var outcome = new Smb1ServerCollector(reader).Collect(new(DateTimeOffset.UtcNow, null, CancellationToken.None));
        Assert.Equal(enabled, outcome.Evidence!["smb1ServerEnabled"]!.GetValue<bool>());
        Assert.Equal(1, calls);
    }

    [Fact]
    public void Missing_or_malformed_output_never_becomes_false()
    {
        SmbServerConfigurationResponse[] invalid =
        [
            new(null, true, false), new(0, true, false), new("0", true, false),
            new(0u, false, false), new(0u, true, null), new(0u, true, 0),
            new(0u, true, "False"), new(0u, true, new object()),
        ];
        foreach (var response in invalid)
        {
            var error = Assert.Throws<CollectorException>(() => new Smb1ServerReader(() => response).ReadEnabled());
            Assert.Equal(ReasonCodes.Unsupported, error.ReasonCode);
        }
    }

    [Theory]
    [InlineData(5u, ReasonCodes.PermissionDenied)]
    [InlineData(0x80070005u, ReasonCodes.PermissionDenied)]
    [InlineData(0x80041003u, ReasonCodes.PermissionDenied)]
    [InlineData(50u, ReasonCodes.Unsupported)]
    [InlineData(120u, ReasonCodes.Unsupported)]
    [InlineData(1460u, ReasonCodes.CollectorTimeout)]
    [InlineData(0x800705B4u, ReasonCodes.CollectorTimeout)]
    [InlineData(1u, ReasonCodes.TemporaryError)]
    public void Getter_failure_is_classified_even_if_output_contains_false(uint status, string reason)
    {
        var reader = new Smb1ServerReader(() => new(status, true, false));
        var error = Assert.Throws<CollectorException>(() => reader.ReadEnabled());
        Assert.Equal(reason, error.ReasonCode);
    }

    [Theory]
    [InlineData(ReasonCodes.Unsupported)]
    [InlineData(ReasonCodes.PermissionDenied)]
    [InlineData(ReasonCodes.CollectorTimeout)]
    [InlineData(ReasonCodes.TemporaryError)]
    public async Task Getter_exception_produces_unavailable_without_evidence(string reason)
    {
        var reader = new Smb1ServerReader(() => throw new CollectorException(reason, "Synthetic getter failure"));
        var items = await new Sikkerheit.Agent.Collectors.Runtime.CollectorRunner().RunAsync(
            [new Smb1ServerCollector(reader)], new(DateTimeOffset.UtcNow, null, CancellationToken.None),
            Sikkerheit.Agent.Collectors.Runtime.CollectorLimits.Default);
        Assert.Null(Assert.Single(items).Outcome.Evidence);
        Assert.Equal(reason, items[0].Outcome.ReasonCode);
    }
}
