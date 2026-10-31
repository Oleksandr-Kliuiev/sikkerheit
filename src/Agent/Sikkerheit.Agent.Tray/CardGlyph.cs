using System.Drawing.Drawing2D;

namespace Sikkerheit.Agent.Tray;

internal enum CardGlyphKind { Brand, Check, Pause, Offline, Unknown, Plug, Scan, Monitor, Shield, Lock, Package, Exit }

internal sealed class CardGlyph : Control
{
    internal CardGlyphKind Kind;
    internal Color Fill;
    internal float Radius;
    internal float ScaleFactor = 1;

    internal CardGlyph()
    {
        TabStop = false; AccessibleRole = AccessibleRole.Graphic;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
    }

    protected override void OnPaintBackground(PaintEventArgs e) => e.Graphics.Clear(Parent?.BackColor ?? BackColor);
    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias;
        if (Kind == CardGlyphKind.Brand)
        {
            CompanyBrand.DrawMark(g, ClientRectangle, BackColor.GetBrightness() < 0.5f);
            return;
        }
        if (Fill.A != 0) CardPaint.Surface(g, ClientRectangle, Fill, Color.Transparent, Radius);
        var size = Math.Min(24 * ScaleFactor, Math.Min(Width, Height));
        var state = g.Save();
        g.TranslateTransform((Width-size)/2, (Height-size)/2); g.ScaleTransform(size/24, size/24);
        using var pen = new Pen(ForeColor, 1.5f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        void Line(float x, float y, float x2, float y2) => g.DrawLine(pen, x, y, x2, y2);
        switch (Kind)
        {
            case CardGlyphKind.Check:
                g.DrawEllipse(pen, 3,3,18,18); Line(8,12,11,15); Line(11,15,16,9); break;
            case CardGlyphKind.Pause:
                g.DrawEllipse(pen, 3,3,18,18); Line(9,8,9,16); Line(15,8,15,16); break;
            case CardGlyphKind.Offline:
                g.DrawArc(pen, 1,5,22,18,218,104); g.DrawArc(pen,5,10,14,12,220,100); Line(3,3,21,21); Line(10,17,12,16); g.DrawEllipse(pen,11.5f,20,1,1); break;
            case CardGlyphKind.Plug:
                Line(9,3,9,8); Line(15,3,15,8); g.DrawRectangle(pen,7,8,10,6); Line(9,14,12,17); Line(15,14,12,17); Line(12,17,12,21); break;
            case CardGlyphKind.Scan:
                Line(3,8,3,3); Line(3,3,8,3); Line(16,3,21,3); Line(21,3,21,8); Line(3,16,3,21); Line(3,21,8,21); Line(16,21,21,21); Line(21,21,21,16); Line(6,12,18,12); break;
            case CardGlyphKind.Monitor:
                g.DrawRectangle(pen,3,4,18,12); Line(12,16,12,20); Line(8,20,16,20); break;
            case CardGlyphKind.Shield:
                g.DrawPolygon(pen,new PointF[] {new(12,2),new(21,6),new(19,16),new(12,22),new(5,16),new(3,6)}); Line(8,12,11,15); Line(11,15,16,9); break;
            case CardGlyphKind.Lock:
                g.DrawRectangle(pen,5,10,14,11); g.DrawArc(pen,8,2,8,14,180,180); Line(12,14,12,17); break;
            case CardGlyphKind.Package:
                g.DrawPolygon(pen,new PointF[] {new(12,2),new(21,7),new(21,17),new(12,22),new(3,17),new(3,7)}); Line(3,7,12,12); Line(21,7,12,12); Line(12,12,12,22); Line(8,4,17,9); break;
            case CardGlyphKind.Exit:
                g.DrawLines(pen,new PointF[] {new(9,3),new(4,3),new(4,21),new(9,21)}); Line(10,12,21,12); Line(17,8,21,12); Line(21,12,17,16); break;
            default:
                g.DrawEllipse(pen,3,3,18,18); g.DrawArc(pen,9,7,6,6,180,260); Line(12,13,12,14); g.DrawEllipse(pen,11.75f,17,0.5f,0.5f); break;
        }
        g.Restore(state);
    }
}
