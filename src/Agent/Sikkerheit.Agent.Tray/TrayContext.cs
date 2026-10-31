using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Tray;

internal sealed class TrayContext : ApplicationContext
{
    private readonly NorwegianText _text;
    private readonly CardForm _card;
    private readonly NotifyIcon _tray;
    private readonly ConceptTrayMenu _menu;
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 15000 };
    private readonly Dictionary<StatusTone, Icon> _icons = Enum.GetValues<StatusTone>().ToDictionary(tone => tone, TrayIcon.Create);
    private bool _reading;
    private bool _disposed;
    private LocalAgentStatus? _snapshot;
    private ServicePresence _presence;
    private DateTimeOffset _observedAt;

    internal TrayContext(NorwegianText text, bool background)
    {
        _text = text;
        _card = new CardForm(text);
        _ = _card.Handle; // receiver for the harmless "show card" message even while hidden
        _menu = new ConceptTrayMenu(text, page => _card.OpenPage(page), ExitThread);
        _card.Icon = _icons[StatusTone.Neutral];
        _tray = new NotifyIcon { Icon = _icons[StatusTone.Neutral], Text = "Sikkerheit", ContextMenuStrip = _menu, Visible = true };
        _tray.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) _card.OpenPage(CardPage.Overview); };
        _timer.Tick += async (_, _) => await RefreshAsync();
        _timer.Start();
        if (!background) _card.OpenPage(CardPage.Overview);
        _card.BeginInvoke((Action)(async () => await RefreshAsync()));
    }

    private async Task RefreshAsync()
    {
        if (_disposed) return;
        // Re-evaluate freshness on every tick even if a previous local I/O call is still pending.
        UpdateView();
        if (_reading) return;
        _reading = true;
        try
        {
            var observation = await Task.Run(() =>
            {
                var observedAt = DateTimeOffset.UtcNow;
                var service = DesktopNative.ReadService();
                var snapshot = WindowsStatusFile.Read();
                // Never display a recent snapshot from a different service process after a restart.
                if (service.State == ServicePresence.Running && snapshot?.ProcessId != service.Pid) snapshot = null;
                return (service.State, Snapshot: snapshot, ObservedAt: observedAt);
            });
            if (_disposed) return;
            _snapshot = observation.Snapshot; _presence = observation.State; _observedAt = observation.ObservedAt;
            UpdateView();
        }
        finally { _reading = false; }
    }

    private void UpdateView()
    {
        var now = DateTimeOffset.UtcNow;
        var presence = now - _observedAt <= LocalAgentStatus.MaximumAge && _observedAt <= now.AddSeconds(30) ? _presence : ServicePresence.Unknown;
        var view = _text.Present(_snapshot, presence, now);
        _card.SetStatus(view); _menu.SetStatus(view);
        var title = "Sikkerheit: " + view.Title;
        _tray.Text = title.Length <= 63 ? title : title[..63];
        _tray.Icon = _icons[view.Tone];
    }

    protected override void ExitThreadCore()
    {
        _timer.Stop();
        _tray.Visible = false;
        _card.AllowExit = true;
        _card.Close();
        base.ExitThreadCore();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _disposed = true;
            _timer.Dispose(); _tray.Dispose(); _menu.Dispose(); _card.Dispose();
            foreach (var icon in _icons.Values) icon.Dispose();
        }
        base.Dispose(disposing);
    }
}
