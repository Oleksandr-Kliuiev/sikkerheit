using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

internal sealed partial class CardForm
{
    private void ApplyAppearance()
    {
        _palette = CardPalette.Read(_verificationDark);
        CardFonts? previous = null;
        if (_fonts is null || _fontDpi != DeviceDpi) { previous = _fonts; _fonts = new CardFonts(DeviceDpi/96f); _fontDpi = DeviceDpi; }
        BackColor = _palette.Window;
        void Set(Control parent)
        {
            foreach (Control child in parent.Controls)
            {
                child.Font = _fonts.Body; child.ForeColor = _palette.Ink;
                if (child is CardLabel label) { label.BackColor = Color.Transparent; label.LineHeight = Px(21); }
                else child.BackColor = parent.BackColor;
                if (child is CardButton button)
                {
                    button.Palette = _palette; button.ScaleFactor = DeviceDpi/96f;
                    button.ForeColor = button.Kind == CardButtonStyle.Surface || button.Kind == CardButtonStyle.Close ? _palette.Ink : _palette.Blue;
                    button.BackColor = button.Kind switch { CardButtonStyle.Soft => _palette.BlueFill, CardButtonStyle.Surface => _palette.Surface, _ => _palette.Window };
                }
                Set(child);
            }
        }
        Set(this);
        foreach (var container in new[] { _facts, _helpSurface, _diagnosticSurface })
        {
            container.BackColor = _palette.Surface; container.Border = _palette.Line; container.Radius = Px(container == _diagnosticSurface ? 6 : 8);
        }
        _diagnostic.BackColor = _palette.Surface; _diagnostic.Font = _fonts.Small;
        foreach (var label in new[] { _description, _contactKey, _collectionKey, _note, _scopeIntro, _scopeNote, _helpIntro, _diagnosticIntro, _receipt, _updated, _platform }) label.ForeColor = _palette.Muted;
        foreach (var label in new[] { _note, _scopeNote, _receipt, _updated, _platform }) { label.Font = _fonts.Small; label.LineHeight = Px(18); }
        foreach (var title in new[] { _title, _scopeTitle, _helpTitle }) { title.Font = _fonts.Title; title.LineHeight = Px(25); title.ForeColor = _palette.Ink; }
        _brandName.Font = _fonts.Medium; _diagnosticTitle.Font = _fonts.Medium;
        _brand.Fill = Color.Transparent; _brand.Radius = 0;
        _brand.ScaleFactor = _statusGlyph.ScaleFactor = DeviceDpi/96f;
        (_statusGlyph.ForeColor,_statusGlyph.Fill) = _view.Tone switch
        {
            StatusTone.Positive => (_palette.Positive,_palette.PositiveFill), StatusTone.Warning => (_palette.Warning,_palette.WarningFill),
            StatusTone.Error => (_palette.Error,_palette.ErrorFill), _ => (_palette.Muted,_palette.Hover),
        };
        _statusGlyph.Radius = Px(12);
        _statusGlyph.Kind = _view.Tone == StatusTone.Error ? CardGlyphKind.Pause :
            _view.Snapshot?.State is "unenrolled" or "enrollmentblocked" ? CardGlyphKind.Plug :
            _view.Snapshot?.Connection == "retrying" ? CardGlyphKind.Offline :
            _view.Snapshot?.Scanning == true ? CardGlyphKind.Scan : _view.Tone == StatusTone.Positive ? CardGlyphKind.Check : CardGlyphKind.Unknown;
        foreach (var item in _scopeRows)
        {
            item.Icon.ForeColor = _palette.Muted; item.Icon.ScaleFactor = DeviceDpi/96f;
            item.Title.Font = _fonts.Medium; item.Description.Font = _fonts.Small; item.Description.LineHeight = Px(18); item.Description.ForeColor = _palette.Muted;
        }
        _factLine.BackColor = _footerLine.BackColor = _navigationLine.BackColor = _palette.Line; Invalidate(true);
        previous?.Dispose();
    }
}
