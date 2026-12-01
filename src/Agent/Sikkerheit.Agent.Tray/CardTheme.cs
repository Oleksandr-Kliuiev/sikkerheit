using Microsoft.Win32;

namespace Sikkerheit.Agent.Tray;

/// <summary>Colors and dimensions from the selected compact concept, independent of the Windows control renderer.</summary>
internal sealed record CardPalette(Color Window, Color Surface, Color Ink, Color Muted, Color Line, Color Hover,
    Color Blue, Color BlueFill, Color Positive, Color PositiveFill, Color Warning, Color WarningFill, Color Error, Color ErrorFill)
{
    internal static CardPalette Read(bool? appearance = null)
    {
        if (SystemInformation.HighContrast)
            return new(SystemColors.Window, SystemColors.Window, SystemColors.WindowText, SystemColors.WindowText,
                SystemColors.WindowText, SystemColors.Control, SystemColors.WindowText, SystemColors.Control,
                SystemColors.WindowText, SystemColors.Control, SystemColors.WindowText, SystemColors.Control,
                SystemColors.WindowText, SystemColors.Control);
        var dark = appearance ?? IsDark();
        Color C(string light, string night) => ColorTranslator.FromHtml(dark ? night : light);
        return new(C("#f5f6f8", "#202329"), C("#ffffff", "#2a2e35"), C("#172331", "#eef3fa"),
            C("#526171", "#b0bdcb"), C("#dce2e9", "#454c56"), C("#e8edf4", "#353d47"),
            C("#174fba", "#a4c5ff"), C("#eaf1ff", "#263952"), C("#176340", "#9de3bd"),
            C("#e9f5ee", "#233d32"), C("#805000", "#f5d398"), C("#fff4dc", "#443923"),
            C("#a12c36", "#ffbac0"), C("#ffedf0", "#462d34"));
    }

    private static bool IsDark()
    {
        try { return Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is int value && value == 0; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException) { return false; }
    }
}

internal sealed class CardFonts(float scale) : IDisposable
{
    internal readonly Font Body = new("Segoe UI", 14 * scale, FontStyle.Regular, GraphicsUnit.Pixel);
    internal readonly Font Small = new("Segoe UI", 12 * scale, FontStyle.Regular, GraphicsUnit.Pixel);
    internal readonly Font Title = new("Segoe UI Semibold", 20 * scale, FontStyle.Regular, GraphicsUnit.Pixel);
    internal readonly Font Medium = new("Segoe UI Semibold", 14 * scale, FontStyle.Regular, GraphicsUnit.Pixel);
    public void Dispose() { Body.Dispose(); Small.Dispose(); Title.Dispose(); Medium.Dispose(); }
}
