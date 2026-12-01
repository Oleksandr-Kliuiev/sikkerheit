using System.Drawing.Drawing2D;

namespace Sikkerheit.Agent.Tray;

/// <summary>The existing Vardahei IT artwork, embedded so the desktop UI remains self-contained.</summary>
internal static class CompanyBrand
{
    private static readonly Bitmap Light = Load("Light");
    private static readonly Bitmap Dark = Load("Dark");
    private static readonly Rectangle Mark = new(0, 0, 512, 512);

    internal static Icon AppIcon()
    {
        using var stream = typeof(CompanyBrand).Assembly.GetManifestResourceStream("Sikkerheit.Agent.Tray.Brand.App.ico")
            ?? throw new InvalidOperationException("Embedded application icon is missing.");
        using var icon = new Icon(stream, 32, 32);
        return (Icon)icon.Clone();
    }

    internal static void DrawMark(Graphics graphics, RectangleF bounds, bool dark)
    {
        var scale = Math.Min(bounds.Width / Mark.Width, bounds.Height / Mark.Height);
        var width = Mark.Width * scale; var height = Mark.Height * scale;
        var target = new RectangleF(bounds.X + (bounds.Width - width) / 2, bounds.Y + (bounds.Height - height) / 2, width, height);
        var previous = graphics.Save();
        graphics.InterpolationMode = InterpolationMode.HighQualityBicubic;
        graphics.PixelOffsetMode = PixelOffsetMode.HighQuality;
        graphics.DrawImage(dark ? Dark : Light, target, Mark, GraphicsUnit.Pixel);
        graphics.Restore(previous);
    }

    private static Bitmap Load(string theme)
    {
        using var stream = typeof(CompanyBrand).Assembly.GetManifestResourceStream($"Sikkerheit.Agent.Tray.Brand.{theme}.png")
            ?? throw new InvalidOperationException("Embedded company logo is missing.");
        using var image = new Bitmap(stream);
        return new Bitmap(image);
    }
}
