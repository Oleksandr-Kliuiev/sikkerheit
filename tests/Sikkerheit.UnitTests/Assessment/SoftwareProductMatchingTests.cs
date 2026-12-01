using System.Text.Json;
using Sikkerheit.Host.Assessment;

namespace Sikkerheit.UnitTests.Assessment;

public sealed class SoftwareProductMatchingTests
{
    [Theory]
    [InlineData("1.9", "1.10", -1)]
    [InlineData("1.10", "1.2", 1)]
    [InlineData("1.2.0", "1.2", 0)]
    [InlineData("01.002", "1.2", 0)]
    [InlineData("18446744073709551615", "2", 1)]
    [InlineData("1.2.3.4.5.6.7.8", "1.2.3.4.5.6.7.8", 0)]
    public void Numeric_comparison_is_shared_with_the_server(string installed, string latest, int sign)
    {
        Assert.Equal(sign, Math.Sign(SoftwareProductMatching.Compare(installed, latest)!.Value));
        Assert.Equal(sign, Math.Sign(SoftwareVersionRules.Compare(installed, latest)!.Value));
    }

    [Theory]
    [InlineData("1.2-beta")]
    [InlineData("1.2+build")]
    [InlineData("unknown")]
    [InlineData("1..2")]
    [InlineData(" 1.2")]
    [InlineData("+1.2")]
    [InlineData("-1")]
    [InlineData("18446744073709551616")]
    [InlineData("1.2.3.4.5.6.7.8.9")]
    [InlineData("١.٢")]
    [InlineData("１.２")]
    [InlineData("1.2\0")]
    [InlineData("")]
    [InlineData(null)]
    public void Unsupported_versions_remain_unknown(string? installed) =>
        Assert.Null(SoftwareProductMatching.Compare(installed, "1.2"));

    private static SoftwareProductMatching.Match Match(string name = "Browser", string publisher = "Vendor",
        string architecture = "x64", string version = "1.9", string mappingArchitecture = "x64", bool duplicate = false)
    {
        var products = JsonSerializer.SerializeToElement(new[] { new { name, publisher, architecture, version } });
        var mapping = new { name = "Browser", publisher = "Vendor", architecture = mappingArchitecture, latestVersion = "1.10" };
        var catalog = JsonSerializer.SerializeToElement(duplicate ? new[] { mapping, mapping } : new[] { mapping });
        return SoftwareProductMatching.Analyze(products, catalog)[0];
    }

    [Fact]
    public void Identity_is_exact_ordinal_case_insensitive_and_does_not_guess_architecture()
    {
        Assert.Equal("outdated", Match("browser", "VENDOR").VersionStatus);
        Assert.Equal("unmapped", Match("Browser Enterprise").MatchStatus);
        Assert.Equal("unmapped", Match(publisher: "Other Vendor").MatchStatus);
        Assert.Equal("unmapped", Match(architecture: "unknown").MatchStatus);
        Assert.Equal("outdated", Match(architecture: "unknown", mappingArchitecture: "any").VersionStatus);
        Assert.Equal("unmapped", Match("Brоwser").MatchStatus); // Cyrillic o is not Latin o.
    }

    [Fact]
    public void Ambiguous_catalogs_never_choose_the_first_match()
    {
        var match = Match(duplicate: true);
        Assert.Equal("ambiguous", match.MatchStatus);
        Assert.Null(match.CatalogIndex);
        Assert.Equal(2, match.MatchCount);
        Assert.Equal("unknown", match.VersionStatus);
    }

    [Fact]
    public void Versions_ahead_of_catalog_are_identified_without_downgrade_advice() =>
        Assert.Equal("newer_than_catalog", Match(version: "2.0").VersionStatus);
}
