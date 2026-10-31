using System.Drawing.Drawing2D;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

internal sealed class ConceptTrayMenu : ContextMenuStrip
{
    private readonly NorwegianText _text;
    private readonly ToolStripMenuItem _header = new() { Enabled = false, Tag = "header" };
    private readonly List<Image> _images = [];
    private CardFonts? _fonts;
    private bool? _appearance;
    private string _summary = "";

    internal ConceptTrayMenu(NorwegianText text, Action<CardPage> open, Action exit)
    {
        _text = text; AutoSize = false; Padding = new Padding(8); ShowImageMargin = false; ShowCheckMargin = false;
        Items.Add(_header); Items.Add(new ToolStripSeparator());
        Items.Add(Item(text.Open, CardGlyphKind.Monitor, () => open(CardPage.Overview)));
        Items.Add(Item(text.Scope, CardGlyphKind.Shield, () => open(CardPage.Scope)));
        Items.Add(Item(text.Help, CardGlyphKind.Unknown, () => open(CardPage.Help)));
        Items.Add(new ToolStripSeparator());
        Items.Add(Item(text.Exit, CardGlyphKind.Exit, exit));
        Items.Add(new ToolStripLabel(text.ExitNote) { Enabled = false, Tag = "note" });
        Opening += (_, _) => ApplyAppearance();
        ApplyAppearance();
    }

    private ToolStripMenuItem Item(string text, CardGlyphKind icon, Action action)
    {
        var item = new ToolStripMenuItem(text, null, (_, _) => action()) { Tag = icon };
        return item;
    }

    internal void SetStatus(StatusView view)
    {
        _header.Text = view.Title;
        _summary = view.Snapshot?.Connection switch
        {
            "available" => _text.Pick("Siste serverforespørsel lyktes.", "Siste førespurnad til tenaren lukkast."),
            "retrying" => _text.Pick("Agenten prøver igjen etter ventetiden.", "Agenten prøver igjen etter ventetida."),
            _ => _text.Unknown,
        };
        ApplyAppearance();
    }

    internal void PrepareVerification(bool dark) { _appearance = dark; ApplyAppearance(); }
    private int Px(int value) => (int)Math.Round(value*DeviceDpi/96d);
    private void ApplyAppearance()
    {
        var palette = CardPalette.Read(_appearance);
        var previous = _fonts; _fonts = new CardFonts(DeviceDpi/96f);
        Font = _fonts.Body; BackColor = palette.Surface; ForeColor = palette.Ink;
        Padding = new Padding(Px(8)); Width = Px(288);
        foreach (var image in _images) image.Dispose(); _images.Clear();
        var height = Padding.Vertical;
        foreach (ToolStripItem item in Items)
        {
            item.AutoSize = false; item.Width = Width-Padding.Horizontal; item.Font = _fonts.Body;
            item.Height = (item.Tag as string) switch { "header" => Px(64), "note" => Px(48), _ => item is ToolStripSeparator ? Px(8) : Px(40) };
            if (item.Tag is CardGlyphKind glyph)
            {
                using var control = new CardGlyph { Kind = glyph, ForeColor = palette.Ink, BackColor = palette.Surface, Size = new Size(Px(16),Px(16)), ScaleFactor = DeviceDpi/96f };
                var image = new Bitmap(Px(16),Px(16)); control.DrawToBitmap(image,new Rectangle(Point.Empty,image.Size));
                _images.Add(image); item.Image = image;
            }
            height += item.Height+item.Margin.Vertical;
        }
        Height = height;
        Renderer = new MenuRenderer(palette,_fonts,_summary,DeviceDpi/96f);
        using var outline = CardPaint.Rounded(new RectangleF(0,0,Width,Height),Px(8));
        var old = Region; Region = new Region(outline); old?.Dispose(); previous?.Dispose();
        Invalidate();
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing) { _fonts?.Dispose(); foreach (var image in _images) image.Dispose(); }
    }

    private sealed class MenuRenderer(CardPalette colors, CardFonts fonts, string summary, float scale) : ToolStripProfessionalRenderer
    {
        private int Px(int value) => (int)Math.Round(value*scale);
        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e) => e.Graphics.Clear(colors.Surface);
        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using var path = CardPaint.Rounded(new RectangleF(0.5f,0.5f,e.ToolStrip.Width-1,e.ToolStrip.Height-1),Px(8));
            using var pen = new Pen(colors.Line); e.Graphics.DrawPath(pen,path);
        }
        protected override void OnRenderImageMargin(ToolStripRenderEventArgs e) { }
        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            if (e.Item.Selected && e.Item.Enabled) CardPaint.Surface(e.Graphics,new Rectangle(Point.Empty,e.Item.Size),colors.Hover,Color.Transparent,Px(4));
        }
        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            using var pen = new Pen(colors.Line); e.Graphics.DrawLine(pen,Px(12),e.Item.Height/2,e.Item.Width-Px(12),e.Item.Height/2);
        }
        protected override void OnRenderItemImage(ToolStripItemImageRenderEventArgs e) { }
        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            if (e.Item.Tag as string == "header")
            {
                TextRenderer.DrawText(e.Graphics,e.Text,fonts.Medium,new Rectangle(Px(12),Px(8),e.Item.Width-Px(24),Px(21)),colors.Ink,TextFormatFlags.NoPadding|TextFormatFlags.NoPrefix);
                TextRenderer.DrawText(e.Graphics,summary,fonts.Small,new Rectangle(Px(12),Px(33),e.Item.Width-Px(24),Px(18)),colors.Muted,TextFormatFlags.NoPadding|TextFormatFlags.NoPrefix);
            }
            else if (e.Item.Tag as string == "note")
                TextRenderer.DrawText(e.Graphics,e.Text,fonts.Small,new Rectangle(Px(12),Px(4),e.Item.Width-Px(24),e.Item.Height-Px(8)),colors.Muted,TextFormatFlags.NoPadding|TextFormatFlags.NoPrefix|TextFormatFlags.WordBreak);
            else
            {
                if (e.Item.Image is { } icon) e.Graphics.DrawImage(icon,new Rectangle(Px(12),(e.Item.Height-Px(16))/2,Px(16),Px(16)));
                TextRenderer.DrawText(e.Graphics,e.Text,fonts.Body,new Rectangle(Px(40),0,e.Item.Width-Px(52),e.Item.Height),colors.Ink,TextFormatFlags.NoPadding|TextFormatFlags.NoPrefix|TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine);
            }
        }
    }
}
