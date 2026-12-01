using Sikkerheit.Host.Reports;

namespace Sikkerheit.UnitTests.Reports;

/// <summary>
/// Reports are rendered again from their snapshots and must keep their bytes, on the service (Linux, ICU 74) and on a
/// developer Mac alike. These are the month names the service writes; a different ICU (a new base image, macOS) that
/// disagrees fails here by name instead of as a changed report digest.
/// </summary>
public sealed class ReportCultureTests
{
    // Full names; short names alone (MMM); short names after a day number (d MMM), which Norwegian writes differently.
    public static TheoryData<string, string, string, string> Months => new()
    {
        { "nb", "januar|februar|mars|april|mai|juni|juli|august|september|oktober|november|desember",
            "jan|feb|mar|apr|mai|jun|jul|aug|sep|okt|nov|des", "jan.|feb.|mars|apr.|mai|juni|juli|aug.|sep.|okt.|nov.|des." },
        { "nn", "januar|februar|mars|april|mai|juni|juli|august|september|oktober|november|desember",
            "jan|feb|mar|apr|mai|jun|jul|aug|sep|okt|nov|des", "jan.|feb.|mars|apr.|mai|juni|juli|aug.|sep.|okt.|nov.|des." },
        { "en", "January|February|March|April|May|June|July|August|September|October|November|December",
            "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sept|Oct|Nov|Dec", "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sept|Oct|Nov|Dec" },
    };

    [Theory]
    [MemberData(nameof(Months))]
    public void Reports_write_the_month_names_the_service_has_always_written(string language, string full, string alone, string afterDay)
    {
        var culture = ReportCulture.For(language);
        var months = Enumerable.Range(1, 12).Select(m => new DateTime(2026, m, 23)).ToArray();
        string Names(string format, Func<string, string> part) => string.Join('|', months.Select(d => part(d.ToString(format, culture))));
        Assert.Equal(full, Names("MMMM", s => s));
        Assert.Equal(full, Names("d MMMM", s => s[3..]));
        Assert.Equal(alone, Names("MMM", s => s));
        Assert.Equal(afterDay, Names("d MMM yyyy", s => s[3..^5]));
        Assert.True(culture.IsReadOnly);
    }

    [Fact]
    public void A_restore_test_in_september_reads_as_on_the_service() =>
        Assert.Equal("23 Sept 2026", new DateTime(2026, 9, 23).ToString("d MMM yyyy", ReportCulture.For("en")));
}
