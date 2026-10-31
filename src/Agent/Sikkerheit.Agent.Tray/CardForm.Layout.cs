namespace Sikkerheit.Agent.Tray;

internal sealed partial class CardForm
{
    private int Px(int value) => (int)Math.Round(value * DeviceDpi / 96d);
    private int Place(CardLabel label, int x, int y, int width)
    {
        var height = label.MeasureHeight(width); label.SetBounds(x,y,width,height); return y+height;
    }

    private void LayoutCard()
    {
        if (!_ready || _layingOut) return;
        _layingOut = true; SuspendLayout();
        try
        {
            var width = Math.Max(Px(240), _requestedWidth);
            var gutter = Px(width < Px(360) ? 16 : 24); var inner = width-2;
            _brand.SetBounds(1+gutter,1+Px(12),Px(24),Px(24));
            var brandHeight = _brandName.MeasureHeight(Px(140));
            _brandName.SetBounds(_brand.Right+Px(8),1+(Px(48)-brandHeight)/2,Px(140),brandHeight);
            _close.SetBounds(width-1-Px(8)-Px(32),1+Px(8),Px(32),Px(32));
            var top = 1+Px(48);
            var navigation = _page != CardPage.Overview;
            _back.Visible = _navigationLine.Visible = navigation;
            if (navigation)
            {
                _back.SetBounds(1+gutter,top,Px(140),Px(44));
                _navigationLine.SetBounds(1,top+Px(44),inner,1); top += Px(44)+1;
            }
            _overview.Visible = _page == CardPage.Overview; _scope.Visible = _page == CardPage.Scope; _help.Visible = _page == CardPage.Help;
            var bodyHeight = _page switch { CardPage.Overview => LayoutOverview(inner,gutter), CardPage.Scope => LayoutScope(inner,gutter), _ => LayoutHelp(inner,gutter) };
            var footerHeight = LayoutFooter(inner,gutter);
            var area = Screen.FromControl(this).WorkingArea;
            var available = Math.Max(Px(160),area.Height-Px(32)-top-footerHeight-1);
            var viewportHeight = Math.Min(bodyHeight,available);
            _viewport.SetBounds(1,top,inner,viewportHeight);
            _viewport.AutoScrollMinSize = new Size(0,bodyHeight);
            var active = _page switch { CardPage.Overview => _overview, CardPage.Scope => _scope, _ => _help };
            active.SetBounds(0,0,inner,bodyHeight);
            if (bodyHeight > available)
            {
                var reduced = inner-SystemInformation.VerticalScrollBarWidth;
                bodyHeight = _page switch { CardPage.Overview => LayoutOverview(reduced,gutter), CardPage.Scope => LayoutScope(reduced,gutter), _ => LayoutHelp(reduced,gutter) };
                active.SetBounds(0,0,reduced,bodyHeight); _viewport.AutoScrollMinSize = new Size(0,bodyHeight);
            }
            _footer.SetBounds(1,top+viewportHeight,inner,footerHeight);
            ClientSize = new Size(width,top+viewportHeight+footerHeight+1);
            using var outline = CardPaint.Rounded(new RectangleF(0,0,Width,Height),Px(12));
            var previous = Region; Region = new Region(outline); previous?.Dispose();
            if (Visible && _verificationDark is null)
            {
                var monitor = Screen.FromControl(this).WorkingArea;
                Location = new(Math.Max(monitor.Left, monitor.Right-Width-Px(16)), Math.Max(monitor.Top, monitor.Bottom-Height-Px(16)));
            }
        }
        finally { ResumeLayout(false); _layingOut = false; Invalidate(true); }
    }

    private int LayoutOverview(int width, int gutter)
    {
        var available = width-gutter*2; var y = Px(24);
        _statusGlyph.SetBounds(gutter,y,Px(44),Px(44));
        var x = _statusGlyph.Right+Px(12); var textWidth = width-gutter-x;
        var end = Place(_title,x,y,textWidth)+Px(8); end = Place(_description,x,end,textWidth);
        y = Math.Max(end,_statusGlyph.Bottom)+Px(24);
        var factsY = y; var factWidth = available-Px(32)-2; var row = 1+Px(12);
        row = Place(_contactKey,Px(16)+1,row,factWidth)+Px(4);
        row = Place(_contact,Px(16)+1,row,factWidth)+Px(12);
        _factLine.SetBounds(Px(16)+1,row,factWidth,1); row++;
        row = Place(_collectionKey,Px(16)+1,row+Px(12),factWidth)+Px(4);
        row = Place(_collection,Px(16)+1,row,factWidth)+Px(12)+1;
        _facts.SetBounds(gutter,factsY,available,row);
        y = Place(_note,gutter,_facts.Bottom+Px(16),available)+Px(24);
        var helpWidth = CardPaint.TextWidth(_helpButton.Text,_helpButton.Font)+Px(32);
        var scopeWidth = CardPaint.TextWidth(_scopeButton.Text,_scopeButton.Font); var height = Px(40);
        if (helpWidth+scopeWidth+Px(12) <= available)
        {
            _helpButton.SetBounds(gutter,y,helpWidth,height); _scopeButton.SetBounds(width-gutter-scopeWidth,y,scopeWidth,height); y += height;
        }
        else
        {
            _helpButton.SetBounds(gutter,y,available,height); y += height+Px(8);
            _scopeButton.SetBounds(gutter,y,available,height); y += height;
        }
        return y+Px(24);
    }

    private int LayoutScope(int width, int gutter)
    {
        var available = width-gutter*2; var y = Px(24);
        y = Place(_scopeTitle,gutter,y,available)+Px(8); y = Place(_scopeIntro,gutter,y,available)+Px(24);
        foreach (var item in _scopeRows)
        {
            item.Icon.SetBounds(gutter,y,Px(20),Px(20));
            var textX = gutter+Px(32); var textWidth = available-Px(32);
            var end = Place(item.Title,textX,y,textWidth)+Px(4); end = Place(item.Description,textX,end,textWidth);
            y = Math.Max(item.Icon.Bottom,end)+Px(16);
        }
        y = Place(_scopeNote,gutter,y,available); return y+Px(24);
    }

    private int LayoutHelp(int width, int gutter)
    {
        var available = width-gutter*2; var y = Px(24);
        y = Place(_helpTitle,gutter,y,available)+Px(8); y = Place(_helpIntro,gutter,y,available)+Px(24);
        var inside = available-Px(32)-2; var row = Px(16)+1;
        row = Place(_diagnosticTitle,Px(16)+1,row,inside)+Px(8); row = Place(_diagnosticIntro,Px(16)+1,row,inside)+Px(24);
        _show.SetBounds(Px(16)+1,row,Math.Min(inside,CardPaint.TextWidth(_show.Text,_show.Font)+Px(32)),Px(40)); row += Px(40);
        _diagnosticSurface.Visible = _copy.Visible = _preview;
        if (_preview)
        {
            row += Px(16); _diagnosticSurface.SetBounds(Px(16)+1,row,inside,Px(176));
            _diagnostic.SetBounds(Px(12),Px(12),inside-Px(24),Px(152)); row += Px(176)+Px(16);
            _copy.SetBounds(Px(16)+1,row,Math.Min(inside,CardPaint.TextWidth(_copy.Text,_copy.Font)+Px(32)),Px(40)); row += Px(40);
        }
        _receipt.Visible = _receipt.Text.Length > 0;
        if (_receipt.Text.Length > 0) row = Place(_receipt,Px(16)+1,row+Px(12),inside);
        _helpSurface.SetBounds(gutter,y,available,row+Px(16)+1); return _helpSurface.Bottom+Px(24);
    }

    private int LayoutFooter(int width, int gutter)
    {
        var available = width-gutter*2; var platformWidth = CardPaint.TextWidth(_platform.Text,_platform.Font);
        var updateWidth = CardPaint.TextWidth(_updated.Text,_updated.Font); var y = Px(12)+1;
        if (updateWidth+platformWidth+Px(16) <= available)
        {
            var bottom = Place(_updated,gutter,y,available-platformWidth-Px(16));
            Place(_platform,width-gutter-platformWidth,y,platformWidth); y = bottom;
        }
        else { y = Place(_updated,gutter,y,available)+Px(8); y = Place(_platform,gutter,y,available); }
        _footerLine.SetBounds(0,0,width,1); return y+Px(12);
    }
}
