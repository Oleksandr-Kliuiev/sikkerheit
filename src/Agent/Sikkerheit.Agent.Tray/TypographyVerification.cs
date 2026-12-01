using System.Drawing.Imaging;

namespace Sikkerheit.Agent.Tray;

/// <summary>Pixel comparison against an unclipped GDI reference, independent of label height measurement.</summary>
internal static class TypographyVerification
{
    internal static void Run(string output, List<string> findings)
    {
        foreach (var size in new[] { 14, 20, 25, 30 })
        {
            using var font = new Font("Segoe UI Semibold", size, FontStyle.Regular, GraphicsUnit.Pixel);
            const string text = "Agenten Ågjpqy";
            using var label = new CardLabel { Text = text, Font = font, ForeColor = Color.Black, BackColor = Color.White, LineHeight = 25, Width = 360 };
            label.Height = label.MeasureHeight(label.Width);
            using var actual = new Bitmap(label.Width, label.Height);
            label.DrawToBitmap(actual, new Rectangle(Point.Empty, actual.Size));
            using var reference = new Bitmap(label.Width + 64, 128);
            using (var g = Graphics.FromImage(reference))
            {
                g.Clear(Color.White);
                TextRenderer.DrawText(g, text, font, new Point(32, 32), Color.Black,
                    TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
            }
            static Rectangle InkBounds(Bitmap image)
            {
                var left = image.Width; var top = image.Height; var right = 0; var bottom = 0;
                for (var y = 0; y < image.Height; y++)
                for (var x = 0; x < image.Width; x++)
                {
                    var c = image.GetPixel(x, y);
                    if (c.R < 250 || c.G < 250 || c.B < 250)
                    { left = Math.Min(left, x); top = Math.Min(top, y); right = Math.Max(right, x+1); bottom = Math.Max(bottom, y+1); }
                }
                return Rectangle.FromLTRB(left, top, right, bottom);
            }
            var expectedInk = InkBounds(reference); var actualInk = InkBounds(actual);
            // GDI uses different antialiasing on a control and a plain bitmap; complete glyph extents must still match.
            if (expectedInk.IsEmpty || actualInk.Size != expectedInk.Size || actualInk.Top < 1 || actualInk.Bottom >= actual.Height)
                findings.Add($"Typography {size}px: glyph bounds differ from unclipped reference ({actualInk}/{expectedInk})");
            actual.Save(Path.Combine(output, $"typography-{size}.png"), ImageFormat.Png);
            reference.Save(Path.Combine(output, $"typography-{size}-reference.png"), ImageFormat.Png);
        }
    }
}
