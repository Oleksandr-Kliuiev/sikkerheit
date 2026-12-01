using System.Runtime.InteropServices;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

internal static class TrayIcon
{
    internal static Icon Create(StatusTone tone)
    {
        using var bitmap = new Bitmap(32, 32);
        using var graphics = Graphics.FromImage(bitmap);
        graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        using var appIcon = CompanyBrand.AppIcon();
        graphics.DrawIcon(appIcon, new Rectangle(0, 0, 32, 32));
        using var white = new SolidBrush(Color.White);
        using var dot = new SolidBrush(tone switch { StatusTone.Positive => Color.FromArgb(23, 99, 64), StatusTone.Warning => Color.FromArgb(128, 80, 0), StatusTone.Error => Color.FromArgb(161, 44, 54), _ => Color.FromArgb(82, 97, 113) });
        graphics.FillEllipse(white, 20, 20, 12, 12); graphics.FillEllipse(dot, 22, 22, 8, 8);
        var handle = bitmap.GetHicon();
        try { using var borrowed = Icon.FromHandle(handle); return (Icon)borrowed.Clone(); }
        finally { DestroyIcon(handle); }
    }
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr handle);
}
