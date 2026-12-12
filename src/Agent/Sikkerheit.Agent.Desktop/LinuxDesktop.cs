using System.Runtime.InteropServices;

namespace Sikkerheit.Agent.Desktop;

internal static class LinuxDesktop
{
    private static readonly List<Delegate> Callbacks = [];
    private static readonly List<Delegate> ViewCallbacks = [];
    private static readonly Gtk.Tick ApplyRefresh = ApplyPending;
    private static Task<Presentation>? _pending;
    private static IntPtr _window, _content, _tray, _menu;
    private static Presentation _view = null!;
    private static string _page = "status", _locale = "nb";
    private static bool _preview, _reading;
    private static string _copyReceipt = "";
    private static int _width = 412;
    private static bool _dark;
    private static string? _liveOutput;
    private static readonly string Brand = Path.Combine(AppContext.BaseDirectory, "Branding");

    internal static int Run(string locale, bool background)
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DBUS_SESSION_BUS_ADDRESS")) ||
            string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY")) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY"))) return 5;
        try { return Start(locale, background); }
        catch (DllNotFoundException) { Console.Error.WriteLine("Sikkerheit: GTK 3 is required for the optional desktop interface."); return 3; }
    }
    internal static int VerifyLive(string locale, string output)
    {
        if (Directory.Exists(output) || File.Exists(output)) return 80;
        Directory.CreateDirectory(output); _liveOutput = output;
        return Run(locale, false);
    }

    private static int Start(string locale, bool background)
    {
        if (Gtk.gtk_init_check(IntPtr.Zero, IntPtr.Zero) == 0) return 5;
        var app = Gtk.g_application_new("no.vardahei.sikkerheit.desktop", 0);
        if (Gtk.g_application_register(app, IntPtr.Zero, IntPtr.Zero) == 0) return 5;
        if (Gtk.g_application_get_is_remote(app) != 0) { if (!background) Gtk.g_application_activate(app); return 0; }
        _locale = locale; _view = Presentation.Read(locale);
        _window = Gtk.gtk_window_new(0);
        Gtk.gtk_window_set_title(_window, "Sikkerheit"); Gtk.gtk_window_set_default_size(_window, 412, -1);
        Gtk.gtk_window_set_decorated(_window, 0); Gtk.gtk_window_set_resizable(_window, 0);
        Gtk.gtk_window_set_icon_from_file(_window, Path.Combine(Brand, "app.png"), IntPtr.Zero);
        On(app, "activate", Show);
        Gtk.Event hide = (_, _, _) => { Hide(); return 1; };
        Connect(_window, "delete-event", hide);
        Gtk.Event key = (_, e, _) => { if (Gtk.gdk_event_get_keyval(e, out var value) != 0 && value == 0xff1b) { Hide(); return 1; } return 0; };
        Connect(_window, "key-press-event", key);
        _tray = Gtk.gtk_status_icon_new_from_file(Path.Combine(Brand, "hicolor/32x32/apps/no.vardahei.sikkerheit.png"));
        Gtk.gtk_status_icon_set_visible(_tray, 1); On(_tray, "activate", Show);
        Gtk.Popup popup = (_, _, _, _) => Menu(); Connect(_tray, "popup-menu", popup);
        var notifier = StatusNotifier.Register(Show, Menu);
        if (notifier) { Gtk.gtk_status_icon_set_visible(_tray, 0); Gtk.gtk_window_set_skip_taskbar_hint(_window, 1); }
        Style(); Render();
        if (!background) Show();
        if (_liveOutput is not null)
        {
            Gtk.Tick snapshot = _ => { CaptureLive(notifier); return 0; }; Callbacks.Add(snapshot); Gtk.g_timeout_add(1000, snapshot, IntPtr.Zero);
            Gtk.Tick stop = _ => { Gtk.gtk_main_quit(); return 0; }; Callbacks.Add(stop); Gtk.g_timeout_add(20000, stop, IntPtr.Zero);
        }
        Gtk.Tick timer = _ => { Refresh(); return 1; }; Callbacks.Add(timer); Gtk.g_timeout_add(15000, timer, IntPtr.Zero);
        Gtk.gtk_main(); Gtk.gtk_status_icon_set_visible(_tray, 0); return 0;
    }

    private static void Refresh()
    {
        if (_reading) return; _reading = true;
        _pending = Task.Run(() => Presentation.Read(_locale));
        _pending.ContinueWith(_ => Gtk.g_idle_add(ApplyRefresh, IntPtr.Zero), TaskScheduler.Default);
    }
    private static int ApplyPending(IntPtr unused)
    {
        var next = _pending is { IsCompletedSuccessfully: true } ? _pending.Result : Presentation.Read(_locale, "stale");
        if (next.Diagnostic != _view.Diagnostic) _copyReceipt = "";
        _view = next; Render(); _pending = null; _reading = false; return 0;
    }

    private static void Menu()
    {
        if (_menu == IntPtr.Zero)
        {
            _menu = Gtk.gtk_menu_new();
            foreach (var (title, action) in new (string, Action)[] { (_view.Status, () => Page("status")), (_view.Scope, () => Page("scope")), (_view.Help, () => Page("help")), (_view.Exit, Gtk.gtk_main_quit) })
            { var item = Gtk.gtk_menu_item_new_with_label(title); On(item, "activate", action); Gtk.gtk_menu_shell_append(_menu, item); }
        }
        Gtk.gtk_widget_show_all(_menu); Gtk.gtk_menu_popup_at_pointer(_menu, IntPtr.Zero);
    }

    private static void CaptureLive(bool notifier)
    {
        void Settle() { while (Gtk.gtk_events_pending() != 0) Gtk.gtk_main_iteration(); }
        var originalHeight = Gtk.gtk_widget_get_allocated_height(_content);
        Page("scope"); Settle(); Page("help"); _preview = true; Render(); Settle(); Page("status"); Settle();
        var compactAgain = Gtk.gtk_widget_get_allocated_height(_content) == originalHeight;
        var width = Gtk.gtk_widget_get_allocated_width(_content); var height = Gtk.gtk_widget_get_allocated_height(_content);
        var surface = Gtk.cairo_image_surface_create(0, width, height); var cairo = Gtk.cairo_create(surface);
        Gtk.gtk_widget_draw(_content, cairo);
        var saved = Gtk.cairo_surface_write_to_png(surface, Path.Combine(_liveOutput!, "live.png")) == 0;
        Gtk.cairo_destroy(cairo); Gtk.cairo_surface_destroy(surface);
        File.WriteAllText(Path.Combine(_liveOutput!, "live.json"), System.Text.Json.JsonSerializer.Serialize(new { pid = Environment.ProcessId, visible = Gtk.gtk_widget_get_visible(_window) != 0, width, height, statusNotifier = notifier, xEmbed = Gtk.gtk_status_icon_is_embedded(_tray) != 0, screenshot = saved, compactAgain }));
    }

    private static void Hide() { _copyReceipt = ""; _preview = false; Gtk.gtk_widget_hide(_window); }
    private static void Show() { Render(); Gtk.gtk_widget_show_all(_window); Gtk.gtk_window_present(_window); }
    private static void Page(string page) { _page = page; _preview = false; _copyReceipt = ""; Show(); }
    private static void On(IntPtr widget, string name, Action action)
    {
        Gtk.Signal signal = (_, _) => action(); Connect(widget, name, signal);
    }
    private static void Connect(IntPtr widget, string name, Delegate signal)
    {
        Callbacks.Add(signal); Gtk.g_signal_connect_data(widget, name, Marshal.GetFunctionPointerForDelegate(signal), IntPtr.Zero, IntPtr.Zero, 0);
    }
    private static IntPtr Box(int orientation = 1, int gap = 0) => Gtk.gtk_box_new(orientation, gap);
    private static void Add(IntPtr box, IntPtr child, bool expand = false) => Gtk.gtk_box_pack_start(box, child, expand ? 1 : 0, 1, 0);
    private static void Class(IntPtr widget, string name)
    { foreach (var value in name.Split(' ', StringSplitOptions.RemoveEmptyEntries)) Gtk.gtk_style_context_add_class(Gtk.gtk_widget_get_style_context(widget), value); }
    private static IntPtr Text(string text, string css = "")
    {
        var label = Gtk.gtk_label_new(text); Gtk.gtk_label_set_xalign(label, 0); Gtk.gtk_label_set_line_wrap(label, 1);
        Gtk.gtk_label_set_max_width_chars(label, Math.Max(16, (_width-104)/8)); if (css.Length > 0) Class(label, css); return label;
    }
    private static IntPtr Button(string text, Action action, string css = "")
    {
        var button = Gtk.gtk_button_new_with_label(text); Gtk.Signal callback = (_, _) => action(); ViewCallbacks.Add(callback);
        Gtk.g_signal_connect_data(button, "clicked", Marshal.GetFunctionPointerForDelegate(callback), IntPtr.Zero, IntPtr.Zero, 0);
        if (css.Length > 0) Class(button, css); return button;
    }
    private static void Pad(IntPtr widget, int value)
    {
        Gtk.gtk_widget_set_margin_start(widget, value); Gtk.gtk_widget_set_margin_end(widget, value);
        Gtk.gtk_widget_set_margin_top(widget, value); Gtk.gtk_widget_set_margin_bottom(widget, value);
    }

    private static void Render(bool announceCopy = false)
    {
        var receipt = IntPtr.Zero;
        if (_content != IntPtr.Zero) Gtk.gtk_container_remove(_window, _content);
        ViewCallbacks.Clear();
        _content = Box(); Class(_content, "sikkerheit"); Gtk.gtk_container_add(_window, _content);
        var header = Box(0, 8); Pad(header, 12); var image = Gtk.gdk_pixbuf_new_from_file_at_scale(Path.Combine(Brand, _dark ? "mark-dark.png" : "mark.png"), 24, 24, 1, IntPtr.Zero);
        Add(header, Gtk.gtk_image_new_from_pixbuf(image)); Gtk.g_object_unref(image); Add(header, Text("Sikkerheit", "brand"), true);
        Add(header, Button("×", Hide, "close")); Add(_content, header);
        var body = Box(1, 16); Pad(body, 24); Add(_content, body);
        if (_page != "status") Add(body, Button("← " + _view.Status, () => Page("status"), "link"));
        if (_page == "status")
        {
            var status = Box(0, 12); var symbol = Text(_view.Tone == "positive" ? "✓" : _view.Tone == "error" ? "Ⅱ" : "?", "chip " + _view.Tone);
            Gtk.gtk_widget_set_size_request(symbol, 44, 44); Gtk.gtk_widget_set_valign(symbol, 1); Gtk.gtk_label_set_xalign(symbol, .5f); Add(status, symbol);
            var heading = Box(1, 8); Add(heading, Text(_view.Title, "title")); Add(heading, Text(_view.Description, "muted")); Add(status, heading, true); Add(body, status);
            var facts = Box(); Class(facts, "facts"); var rows = Box(1, 8); Pad(rows, 16); Add(facts, rows);
            Add(rows, Text(_view.ContactLabel, "muted")); Add(rows, Text(_view.Contact)); Add(rows, Gtk.gtk_separator_new(0));
            Add(rows, Text(_view.CollectionLabel, "muted")); Add(rows, Text(_view.Collection)); Add(body, facts);
            Add(body, Text(_view.Note, "muted small")); var actions = Box(0, 12);
            Add(actions, Button(_view.Help, () => Page("help"), "soft")); Add(actions, Button(_view.Scope, () => Page("scope"), "link")); Add(body, actions);
        }
        else if (_page == "scope")
        {
            Add(body, Text(_view.Scope, "title")); Add(body, Text(_view.ScopeIntro, "muted"));
            foreach (var group in _view.Groups) { var row = Box(1, 4); Add(row, Text(group.Title, "brand")); Add(row, Text(group.Description, "muted")); Add(body, row); }
            Add(body, Text(_view.ScopeNote, "muted small"));
        }
        else
        {
            Add(body, Text(_view.Help, "title")); Add(body, Text(_view.HelpText, "muted"));
            Add(body, Button(_view.ShowDiagnostic, () => { _preview = true; Render(); }, "soft"));
            if (_preview)
            {
                var diagnostic = Text(_view.Diagnostic); Gtk.gtk_label_set_selectable(diagnostic, 1); Pad(diagnostic, 12);
                var preview = Box(); Class(preview, "facts"); Add(preview, diagnostic); Add(body, preview);
                Add(body, Button(_view.Copy, () =>
                {
                    var clipboard = Gtk.gtk_clipboard_get(Gtk.gdk_atom_intern_static_string("CLIPBOARD"));
                    _copyReceipt = _view.CopyFailed;
                    if (clipboard != IntPtr.Zero)
                    {
                        // GTK returns void. Let the user verify the paste without reading their clipboard.
                        Gtk.gtk_clipboard_set_text(clipboard, _view.Diagnostic, -1);
                        _copyReceipt = _view.CopyAttempt;
                    }
                    Render(announceCopy: true);
                }, "soft"));
                if (_copyReceipt.Length > 0)
                {
                    receipt = Text(_copyReceipt, "muted small");
                    Gtk.gtk_widget_set_can_focus(receipt, 1);
                    Add(body, receipt);
                }
            }
            Add(body, Button(_view.Exit, Gtk.gtk_main_quit, "link"));
        }
        Add(_content, Gtk.gtk_separator_new(0)); var footer = Box(0, 8); Pad(footer, 16);
        Add(footer, Text(_view.Updated, "muted small"), true); Add(footer, Text("Linux", "muted small")); Add(_content, footer);
        if (_tray != IntPtr.Zero) Gtk.gtk_status_icon_set_tooltip_text(_tray, "Sikkerheit: " + _view.Title);
        Gtk.gtk_widget_show_all(_content);
        // Focus the new result for keyboard and assistive technology only on an explicit copy.
        if (announceCopy && receipt != IntPtr.Zero) Gtk.gtk_widget_grab_focus(receipt);
        Gtk.gtk_window_resize(_window, _width, 1); // shrink again after leaving a taller scope/diagnostic page
    }

    internal static int Verify(string output)
    {
        if (Directory.Exists(output) || File.Exists(output)) return 80;
        if (Gtk.gtk_init_check(IntPtr.Zero, IntPtr.Zero) == 0) return 5;
        Directory.CreateDirectory(output); var findings = new List<string>(); var captures = 0;
        foreach (var locale in new[] { "nb", "nn" })
        foreach (var dark in new[] { false, true })
        foreach (var width in new[] { 320, 390, 768, 1440 })
        foreach (var state in new[] { "healthy", "retrying", "stopped", "stale", "enrollment", "scanning" })
        foreach (var page in new[] { "status", "scope", "help" })
        {
            _window = Gtk.gtk_offscreen_window_new(); _content = IntPtr.Zero; _width = Math.Min(412, width);
            Gtk.gtk_window_set_default_size(_window, _width, -1);
            _view = Presentation.Read(locale, state); _page = page; _preview = page == "help";
            Style(dark); Render(); Gtk.gtk_widget_show_all(_window);
            while (Gtk.gtk_events_pending() != 0) Gtk.gtk_main_iteration();
            var name = $"{locale}-{(dark ? "dark" : "light")}-{width}-{state}-{page}";
            if (Gtk.gtk_widget_get_allocated_width(_content) > _width) findings.Add(name + ": horizontal overflow");
            InspectText(_content, name, findings);
            var image = Gtk.gtk_offscreen_window_get_pixbuf(_window);
            if (image == IntPtr.Zero || Gtk.gdk_pixbuf_savev(image, Path.Combine(output, name + ".png"), "png", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) == 0) findings.Add(name + ": capture failed");
            if (image != IntPtr.Zero) Gtk.g_object_unref(image);
            Gtk.gtk_widget_destroy(_window); _content = IntPtr.Zero; captures++;
        }
        File.WriteAllText(Path.Combine(output, "result.json"), System.Text.Json.JsonSerializer.Serialize(new { captures, findings }));
        return findings.Count == 0 ? 0 : 1;
    }

    private static void InspectText(IntPtr widget, string name, List<string> findings)
    {
        if (Gtk.g_type_check_instance_is_a(widget, Gtk.gtk_label_get_type()) != 0)
        {
            Gtk.pango_layout_get_pixel_size(Gtk.gtk_label_get_layout(widget), out var width, out var height);
            if (width > Gtk.gtk_widget_get_allocated_width(widget) || height > Gtk.gtk_widget_get_allocated_height(widget)) findings.Add(name + ": clipped native text");
        }
        if (Gtk.g_type_check_instance_is_a(widget, Gtk.gtk_container_get_type()) == 0) return;
        var children = Gtk.gtk_container_get_children(widget);
        for (var node = children; node != IntPtr.Zero; node = Marshal.ReadIntPtr(node, IntPtr.Size)) InspectText(Marshal.ReadIntPtr(node), name, findings);
        Gtk.g_list_free(children);
    }

    private static void Style(bool? appearance = null)
    {
        Gtk.GetBool(Gtk.gtk_settings_get_default(), "gtk-application-prefer-dark-theme", out var dark, IntPtr.Zero);
        Gtk.GetString(Gtk.gtk_settings_get_default(), "gtk-theme-name", out var theme, IntPtr.Zero);
        if ((Marshal.PtrToStringUTF8(theme) ?? "").Contains("dark", StringComparison.OrdinalIgnoreCase)) dark = 1;
        Gtk.g_free(theme);
        if (appearance is { } forced) dark = forced ? 1 : 0;
        _dark = dark != 0;
        var window = dark != 0 ? "#202329" : "#f5f6f8"; var ink = dark != 0 ? "#eef3fa" : "#172331";
        var surface = dark != 0 ? "#2a2e35" : "#ffffff"; var muted = dark != 0 ? "#b0bdcb" : "#526171";
        var blue = dark != 0 ? "#a4c5ff" : "#174fba"; var soft = dark != 0 ? "#263952" : "#eaf1ff";
        var css = $".sikkerheit {{ background:{window}; color:{ink}; font-family:Sans; font-size:14px; border-radius:12px; }} .sikkerheit label {{ color:{ink}; padding:2px 0; }} .sikkerheit .title {{ font-size:20px; font-weight:600; }} .sikkerheit .brand {{ font-weight:600; }} .sikkerheit .muted {{ color:{muted}; }} .sikkerheit .small {{ font-size:12px; }} .sikkerheit .facts {{ background:{surface}; border:1px solid {muted}; border-radius:8px; }} .sikkerheit button {{ min-height:32px; border-radius:6px; padding:4px 12px; }} .sikkerheit .soft {{ background:{soft}; color:{blue}; border:0; }} .sikkerheit .link,.sikkerheit .close {{ background:transparent; color:{blue}; border:0; box-shadow:none; }} .sikkerheit button label {{ color:inherit; }} .sikkerheit button:hover {{ background:{(dark != 0 ? "#353d47" : "#e8edf4")}; }} .sikkerheit .close {{ min-height:24px; min-width:24px; padding:0; }} .sikkerheit .chip.positive {{ background:{(dark != 0 ? "#233d32" : "#e9f5ee")}; color:{(dark != 0 ? "#9de3bd" : "#176340")}; }} .sikkerheit .chip.error {{ background:{(dark != 0 ? "#462d34" : "#ffedf0")}; color:{(dark != 0 ? "#ffbac0" : "#a12c36")}; }} .sikkerheit .chip.warning {{ background:{(dark != 0 ? "#443923" : "#fff4dc")}; color:{(dark != 0 ? "#f5d398" : "#805000")}; }} .sikkerheit .chip {{ border-radius:12px; background:{soft}; color:{blue}; font-size:24px; }}";
        var provider = Gtk.gtk_css_provider_new(); Gtk.gtk_css_provider_load_from_data(provider, css, -1, IntPtr.Zero);
        Gtk.gtk_style_context_add_provider_for_screen(Gtk.gdk_screen_get_default(), provider, 600); Gtk.g_object_unref(provider);
    }
}
