using System.Drawing.Drawing2D;

namespace Sikkerheit.Agent.Tray;

internal static class CardPaint
{
    internal static GraphicsPath Rounded(RectangleF rectangle, float radius)
    {
        var path = new GraphicsPath();
        var d = Math.Min(radius * 2, Math.Min(rectangle.Width, rectangle.Height));
        if (d <= 0) { path.AddRectangle(rectangle); return path; }
        path.AddArc(rectangle.Left, rectangle.Top, d, d, 180, 90);
        path.AddArc(rectangle.Right - d, rectangle.Top, d, d, 270, 90);
        path.AddArc(rectangle.Right - d, rectangle.Bottom - d, d, d, 0, 90);
        path.AddArc(rectangle.Left, rectangle.Bottom - d, d, d, 90, 90);
        path.CloseFigure(); return path;
    }

    internal static void Surface(Graphics g, Rectangle rectangle, Color fill, Color border, float radius, float stroke = 1)
    {
        if (rectangle.Width < 2 || rectangle.Height < 2) return;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using var path = Rounded(new RectangleF(rectangle.X + stroke / 2, rectangle.Y + stroke / 2, rectangle.Width - stroke, rectangle.Height - stroke), radius);
        using var brush = new SolidBrush(fill); g.FillPath(brush, path);
        if (border.A != 0) { using var pen = new Pen(border, stroke); g.DrawPath(pen, path); }
    }

    internal static List<string> Lines(string text, Font font, int width)
    {
        var result = new List<string>();
        foreach (var paragraph in text.Replace("\r", "").Split('\n'))
        {
            var line = "";
            foreach (var word in paragraph.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                var candidate = line.Length == 0 ? word : line + " " + word;
                if (line.Length > 0 && TextWidth(candidate, font) > width) { result.Add(line); line = word; }
                else line = candidate;
            }
            result.Add(line);
        }
        return result;
    }

    internal static int TextWidth(string text, Font font) => TextRenderer.MeasureText(text, font, Size.Empty,
        TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine).Width;
}

internal sealed class CardLabel : Label
{
    internal int LineHeight = 21;
    // A font's complete native line can exceed the design's nominal line height.
    // Reserving that line plus breathing room keeps descenders such as g/j/y intact.
    private int ActualLineHeight => Math.Max(LineHeight, Font.Height + (int)Math.Ceiling(4 * DeviceDpi / 96d));
    internal CardLabel() { AutoSize = false; UseMnemonic = false; BackColor = Color.Transparent; SetStyle(ControlStyles.OptimizedDoubleBuffer, true); }
    internal int MeasureHeight(int width) => Text.Length == 0 ? 0 : CardPaint.Lines(Text, Font, Math.Max(1, width)).Count * ActualLineHeight;
    protected override void OnPaint(PaintEventArgs e)
    {
        var lines = CardPaint.Lines(Text, Font, Math.Max(1, Width));
        var height = ActualLineHeight;
        var y = 0;
        foreach (var line in lines)
        {
            TextRenderer.DrawText(e.Graphics, line, Font, new Rectangle(0, y, Width, height), ForeColor,
                TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter | TextFormatFlags.PreserveGraphicsClipping);
            y += height;
        }
    }
}

internal sealed class CardSurface : Panel
{
    internal Color Border = Color.Transparent;
    internal float Radius = 8;
    internal CardSurface() { SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true); }
    protected override void OnPaintBackground(PaintEventArgs e) => e.Graphics.Clear(Parent?.BackColor ?? BackColor);
    protected override void OnPaint(PaintEventArgs e) => CardPaint.Surface(e.Graphics, ClientRectangle, BackColor, Border, Radius);
}

internal enum CardButtonStyle { Soft, Surface, Link, Close }

internal sealed class CardButton : Button
{
    internal CardButtonStyle Kind;
    internal CardPalette Palette = CardPalette.Read();
    internal float ScaleFactor = 1;
    private bool _hover;
    private bool _down;
    private bool _inspectionFocus;
    internal void InspectState(bool hover, bool focus) { _hover = hover; _inspectionFocus = focus; Invalidate(); }

    internal CardButton()
    {
        AutoSize = false; FlatStyle = FlatStyle.Flat; UseVisualStyleBackColor = false;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? Palette.Window);
        var fill = _hover || _down ? Palette.Hover : BackColor;
        if (Kind is CardButtonStyle.Soft or CardButtonStyle.Surface || Kind == CardButtonStyle.Close && (_hover || _down))
            CardPaint.Surface(e.Graphics, ClientRectangle, fill, Kind == CardButtonStyle.Surface ? Palette.Line : Color.Transparent,
                (Kind == CardButtonStyle.Close ? 4 : 6) * ScaleFactor);
        if (Kind == CardButtonStyle.Close)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using var pen = new Pen(ForeColor, 1.5f * ScaleFactor) { StartCap = LineCap.Round, EndCap = LineCap.Round };
            var r = 4 * ScaleFactor; var x = Width / 2f; var y = Height / 2f;
            e.Graphics.DrawLine(pen, x-r, y-r, x+r, y+r); e.Graphics.DrawLine(pen, x+r, y-r, x-r, y+r);
        }
        else
        {
            var flags = TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine;
            if (Kind == CardButtonStyle.Link) flags |= TextFormatFlags.Left;
            else flags |= TextFormatFlags.HorizontalCenter;
            if (Kind == CardButtonStyle.Link && _hover)
            {
                using var underlined = new Font(Font,Font.Style|FontStyle.Underline);
                TextRenderer.DrawText(e.Graphics,Text,underlined,ClientRectangle,ForeColor,flags);
            }
            else TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, ForeColor, flags);
        }
        if (Focused && ShowFocusCues || _inspectionFocus)
        {
            using var focus = CardPaint.Rounded(new RectangleF(2.5f*ScaleFactor,2.5f*ScaleFactor,Width-5*ScaleFactor,Height-5*ScaleFactor),4*ScaleFactor);
            using var pen = new Pen(Palette.Blue,2*ScaleFactor); e.Graphics.DrawPath(pen,focus);
        }
    }

    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; _down = false; Invalidate(); }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); _down = e.Button == MouseButtons.Left; Invalidate(); }
    protected override void OnMouseUp(MouseEventArgs e) { base.OnMouseUp(e); _down = false; Invalidate(); }
    protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
    protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }
}
