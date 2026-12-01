using System.Globalization;

namespace Sikkerheit.Host.Reports;

/// <summary>
/// The culture reports are written with. Culture data comes from the ICU library of the machine, and ICU versions disagree on
/// the en-GB short name of September: the service image (Ubuntu 24.04, ICU 74) writes «Sept», macOS writes «Sep». Delivered
/// reports are rendered again from their snapshots and must keep their bytes, so the short month names the service has always
/// written are fixed here; everything else is the ICU data, which agrees on both (ReportCultureTests).
/// </summary>
internal static class ReportCulture
{
    private static readonly string[] EnglishShortMonths = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sept", "Oct", "Nov", "Dec", ""];

    private static readonly CultureInfo Bokmal = CultureInfo.GetCultureInfo("nb-NO");
    private static readonly CultureInfo Nynorsk = CultureInfo.GetCultureInfo("nn-NO");
    private static readonly CultureInfo English = English_();

    internal static CultureInfo For(string language) => language switch { "nb" => Bokmal, "nn" => Nynorsk, _ => English };

    private static CultureInfo English_()
    {
        var culture = (CultureInfo)CultureInfo.GetCultureInfo("en-GB").Clone();
        culture.DateTimeFormat.AbbreviatedMonthNames = EnglishShortMonths;
        culture.DateTimeFormat.AbbreviatedMonthGenitiveNames = EnglishShortMonths;
        return CultureInfo.ReadOnly(culture);
    }
}
