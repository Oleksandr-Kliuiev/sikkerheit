using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

internal enum CardPage { Overview, Scope, Help }

internal sealed partial class CardForm : Form
{
    private readonly NorwegianText _text;
    private readonly Panel _viewport = new() { AutoScroll = true };
    private readonly Panel _overview = new();
    private readonly Panel _scope = new();
    private readonly Panel _help = new();
    private readonly CardGlyph _brand = new() { Kind = CardGlyphKind.Brand, AccessibleName = "Vardahei IT" };
    private readonly CardLabel _brandName = new() { Text = "Sikkerheit" };
    private readonly CardButton _close;
    private readonly CardButton _back;
    private readonly CardGlyph _statusGlyph = new();
    private readonly CardLabel _title = new();
    private readonly CardLabel _description = new();
    private readonly CardSurface _facts = new();
    private readonly CardLabel _contactKey;
    private readonly CardLabel _contact = new();
    private readonly CardLabel _collectionKey;
    private readonly CardLabel _collection = new();
    private readonly Panel _factLine = new();
    private readonly CardLabel _note;
    private readonly CardButton _helpButton;
    private readonly CardButton _scopeButton;
    private readonly CardLabel _scopeTitle;
    private readonly CardLabel _scopeIntro;
    private readonly CardLabel _scopeNote;
    private readonly List<(CardGlyph Icon, CardLabel Title, CardLabel Description)> _scopeRows = [];
    private readonly CardLabel _helpTitle;
    private readonly CardLabel _helpIntro;
    private readonly CardSurface _helpSurface = new();
    private readonly CardLabel _diagnosticTitle;
    private readonly CardLabel _diagnosticIntro;
    private readonly CardButton _show;
    private readonly CardSurface _diagnosticSurface = new();
    private readonly TextBox _diagnostic = new() { Multiline = true, AutoSize = false, ReadOnly = true, BorderStyle = BorderStyle.None, ScrollBars = ScrollBars.Vertical };
    private readonly CardButton _copy;
    private readonly CardLabel _receipt = new();
    private readonly Panel _footer = new();
    private readonly Panel _footerLine = new();
    private readonly Panel _navigationLine = new();
    private readonly CardLabel _updated = new();
    private readonly CardLabel _platform = new() { Text = "Windows" };
    private CardPalette _palette = CardPalette.Read();
    private CardFonts? _fonts;
    private int _fontDpi;
    private StatusView _view;
    private CardPage _page;
    private bool? _verificationDark;
    private bool _preview;
    private bool _layingOut;
    private bool _ready;
    private int _requestedWidth = 412;
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal bool AllowExit { get; set; }

    internal CardForm(NorwegianText text)
    {
        _text = text; _view = text.Present(null, ServicePresence.Unknown, DateTimeOffset.UtcNow);
        Text = "Sikkerheit"; AccessibleName = "Sikkerheit";
        AutoScaleMode = AutoScaleMode.None;
        FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual; DoubleBuffered = true;
        _close = Action("", Hide, CardButtonStyle.Close); _close.AccessibleName = text.Close;
        _back = Action("← " + text.StatusLabel, () => OpenPage(CardPage.Overview), CardButtonStyle.Link);
        _contactKey = Label(text.Contact); _collectionKey = Label(text.Collection); _note = Label(text.AssessmentNote);
        _helpButton = Action(text.Help, () => OpenPage(CardPage.Help), CardButtonStyle.Soft);
        _scopeButton = Action(text.Scope, () => OpenPage(CardPage.Scope), CardButtonStyle.Link);
        _scopeTitle = Label(text.Scope); _scopeIntro = Label(text.ScopeIntro); _scopeNote = Label(text.ScopeNote);
        _helpTitle = Label(text.Help); _helpIntro = Label(text.HelpText);
        _diagnosticTitle = Label(text.DiagnosticHeading); _diagnosticIntro = Label(text.DiagnosticIntro);
        _show = Action(text.ShowDiagnostic, ShowDiagnosticPreview, CardButtonStyle.Soft);
        _copy = Action(text.Copy, CopyDiagnostic, CardButtonStyle.Surface); _diagnostic.AccessibleName = text.ShowDiagnostic;
        Controls.AddRange([_brand, _brandName, _close, _back, _navigationLine, _viewport, _footer]);
        _viewport.Controls.AddRange([_overview, _scope, _help]);
        _overview.Controls.AddRange([_statusGlyph, _title, _description, _facts, _note, _helpButton, _scopeButton]);
        _facts.Controls.AddRange([_contactKey, _contact, _factLine, _collectionKey, _collection]);
        _scope.Controls.AddRange([_scopeTitle, _scopeIntro, _scopeNote]);
        var glyphs = new[] { CardGlyphKind.Monitor, CardGlyphKind.Shield, CardGlyphKind.Lock, CardGlyphKind.Package };
        foreach (var (index, item) in text.ScopeGroups.Index())
        {
            var icon = new CardGlyph { Kind = glyphs[index] }; var title = Label(item.Title); var description = Label(item.Description);
            _scopeRows.Add((icon, title, description)); _scope.Controls.AddRange([icon, title, description]);
        }
        _help.Controls.AddRange([_helpTitle, _helpIntro, _helpSurface]);
        _helpSurface.Controls.AddRange([_diagnosticTitle, _diagnosticIntro, _show, _diagnosticSurface, _copy, _receipt]);
        _diagnosticSurface.Controls.Add(_diagnostic); _footer.Controls.AddRange([_footerLine, _updated, _platform]);
        _facts.Name = "ConceptFacts"; _title.Name = "ConceptTitle"; _statusGlyph.Name = "ConceptStatusIcon";
        _helpButton.Name = "ConceptPrimaryAction"; _scopeButton.Name = "ConceptScopeAction";
        _brand.Name = "ConceptBrand"; _close.Name = "ConceptClose";
        FormClosing += (_, e) => { if (!AllowExit && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); } };
        _ready = true; SetStatus(_view);
    }

    private static CardLabel Label(string text) => new() { Text = text };
    private static CardButton Action(string text, Action action, CardButtonStyle kind)
    {
        var button = new CardButton { Text = text, AccessibleName = text, Kind = kind };
        button.Click += (_, _) => action(); return button;
    }

    internal void ShowDiagnosticPreview() { _preview = true; _diagnostic.Text = _text.Diagnostic(_view); LayoutCard(); }
    internal bool HasDiagnosticPreview() => _diagnostic.Visible && _diagnostic.Height >= Px(100) && _diagnostic.Text.Length > 0;
    private void CopyDiagnostic()
    {
        _diagnostic.Text = _text.Diagnostic(_view);
        try { Clipboard.SetText(_diagnostic.Text); _receipt.Text = _text.Copied; }
        catch (System.Runtime.InteropServices.ExternalException) { _diagnostic.SelectAll(); _diagnostic.Focus(); _receipt.Text = _text.CopyFailed; }
        LayoutCard();
        _receipt.AccessibilityObject.RaiseAutomationNotification(
            System.Windows.Forms.Automation.AutomationNotificationKind.ActionCompleted,
            System.Windows.Forms.Automation.AutomationNotificationProcessing.MostRecent, _receipt.Text);
    }

    internal void SetStatus(StatusView view)
    {
        _view = view; _title.Text = view.Title; _description.Text = view.Description;
        _contact.Text = _text.Time(view.Snapshot?.LastCheckInAt); _collection.Text = _text.Time(view.Snapshot?.LastScanAt);
        _updated.Text = _text.Updated(view.Snapshot?.PublishedAt);
        if (_preview && _diagnostic.Text != _text.Diagnostic(view))
        {
            _receipt.Text = "";
            _diagnostic.Text = _text.Diagnostic(view);
        }
        ApplyAppearance(); LayoutCard();
    }

    internal void OpenPage(CardPage page)
    {
        _page = page; _preview = false; _receipt.Text = ""; ApplyAppearance();
        var area = Screen.FromPoint(Cursor.Position).WorkingArea;
        _requestedWidth = Math.Min(Px(412), area.Width-Px(32)); _viewport.AutoScrollPosition = Point.Empty; LayoutCard();
        Location = new(Math.Max(area.Left, area.Right-Width-Px(16)), Math.Max(area.Top, area.Bottom-Height-Px(16)));
        Show(); Activate();
    }

    internal void PrepareVerification(int width, bool dark) { _verificationDark = dark; _requestedWidth = Math.Min(width, Px(412)); ApplyAppearance(); LayoutCard(); }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        if (_ready) { _requestedWidth = Px(412); ApplyAppearance(); LayoutCard(); }
    }
    protected override void OnPaint(PaintEventArgs e) { base.OnPaint(e); CardPaint.Surface(e.Graphics, ClientRectangle, _palette.Window, _palette.Line, Px(12)); }
    protected override CreateParams CreateParams { get { var parameters = base.CreateParams; parameters.ClassStyle |= 0x20000; return parameters; } }
    protected override void WndProc(ref Message message)
    {
        if ((uint)message.Msg == DesktopNative.ShowMessage) { OpenPage(CardPage.Overview); return; }
        base.WndProc(ref message);
    }
    protected override bool ProcessCmdKey(ref Message message, Keys keyData)
    {
        if (keyData == Keys.Escape) { Hide(); return true; }
        return base.ProcessCmdKey(ref message, keyData);
    }
    protected override void Dispose(bool disposing) { base.Dispose(disposing); if (disposing) _fonts?.Dispose(); }
}
