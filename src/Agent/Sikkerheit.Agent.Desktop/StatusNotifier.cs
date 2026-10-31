using System.Runtime.InteropServices;

namespace Sikkerheit.Agent.Desktop;

/// <summary>Read-only freedesktop StatusNotifierItem; incoming methods can only show this user's card.</summary>
internal static class StatusNotifier
{
    private const string Gio = "libgio-2.0.so.0", GLib = "libglib-2.0.so.0";
    private static Action _show = null!;
    private static Action _menu = null!;
    private static IntPtr _pixmap, _vtable;
    private static readonly Method MethodCallback = Call;
    private static readonly Property PropertyCallback = Get;
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate void Method(IntPtr connection, IntPtr sender, IntPtr path, IntPtr iface, IntPtr method, IntPtr parameters, IntPtr invocation, IntPtr data);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)] private delegate IntPtr Property(IntPtr connection, IntPtr sender, IntPtr path, IntPtr iface, IntPtr property, IntPtr error, IntPtr data);

    internal static bool Register(Action show, Action menu)
    {
        _show = show;
        _menu = menu;
        var connection = g_bus_get_sync(2, IntPtr.Zero, IntPtr.Zero); // session bus only
        if (connection == IntPtr.Zero) return false;
        const string xml = "<node><interface name='org.kde.StatusNotifierItem'><method name='Activate'><arg type='i' direction='in'/><arg type='i' direction='in'/></method><method name='SecondaryActivate'><arg type='i' direction='in'/><arg type='i' direction='in'/></method><method name='ContextMenu'><arg type='i' direction='in'/><arg type='i' direction='in'/></method><property name='Category' type='s' access='read'/><property name='Id' type='s' access='read'/><property name='Title' type='s' access='read'/><property name='Status' type='s' access='read'/><property name='IconName' type='s' access='read'/><property name='IconThemePath' type='s' access='read'/><property name='IconPixmap' type='a(iiay)' access='read'/><property name='ItemIsMenu' type='b' access='read'/></interface></node>";
        var node = g_dbus_node_info_new_for_xml(xml, IntPtr.Zero);
        if (node == IntPtr.Zero) return false;
        var info = g_dbus_node_info_lookup_interface(node, "org.kde.StatusNotifierItem");
        _vtable = Marshal.AllocHGlobal(IntPtr.Size * 11);
        for (var i = 0; i < 11; i++) Marshal.WriteIntPtr(_vtable, i * IntPtr.Size, IntPtr.Zero);
        Marshal.WriteIntPtr(_vtable, 0, Marshal.GetFunctionPointerForDelegate(MethodCallback));
        Marshal.WriteIntPtr(_vtable, IntPtr.Size, Marshal.GetFunctionPointerForDelegate(PropertyCallback));
        if (g_dbus_connection_register_object(connection, "/StatusNotifierItem", info, _vtable, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero) == 0) return false;
        var bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Branding/tray.argb"));
        if (bytes.Length != 4096) return false;
        var type = g_variant_type_new("a(iiay)");
        _pixmap = g_variant_ref_sink(g_variant_parse(type, "[(32,32,[" + string.Join(',', bytes.Select(b => "0x" + b.ToString("x2"))) + "])]", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero));
        g_variant_type_free(type);
        if (_pixmap == IntPtr.Zero) return false;
        var unique = Marshal.PtrToStringUTF8(g_dbus_connection_get_unique_name(connection))!;
        var args = g_variant_new_tuple([g_variant_new_string(unique)], 1);
        var response = g_dbus_connection_call_sync(connection, "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "RegisterStatusNotifierItem", args, IntPtr.Zero, 0, 1000, IntPtr.Zero, IntPtr.Zero);
        if (response == IntPtr.Zero) return false;
        g_variant_unref(response); return true;
    }

    private static void Call(IntPtr connection, IntPtr sender, IntPtr path, IntPtr iface, IntPtr method, IntPtr parameters, IntPtr invocation, IntPtr data)
    {
        var name = Marshal.PtrToStringUTF8(method);
        if (name is "Activate" or "SecondaryActivate" or "ContextMenu") { if (name == "ContextMenu") _menu(); else _show(); g_dbus_method_invocation_return_value(invocation, IntPtr.Zero); }
        else g_dbus_method_invocation_return_dbus_error(invocation, "org.freedesktop.DBus.Error.UnknownMethod", "Unsupported method");
    }

    private static IntPtr Get(IntPtr connection, IntPtr sender, IntPtr path, IntPtr iface, IntPtr property, IntPtr error, IntPtr data)
    {
        var name = Marshal.PtrToStringUTF8(property);
        if (name == "ItemIsMenu") return g_variant_new_boolean(0);
        if (name == "IconPixmap") return g_variant_ref(_pixmap);
        var value = name switch
        {
            "Category" => "SystemServices", "Id" => "no.vardahei.sikkerheit", "Title" => "Sikkerheit", "Status" => "Active",
            "IconName" => "no.vardahei.sikkerheit", "IconThemePath" => Path.Combine(AppContext.BaseDirectory, "Branding/hicolor/32x32/apps"), _ => "",
        };
        return g_variant_new_string(value);
    }
    [DllImport(Gio)] private static extern IntPtr g_bus_get_sync(int type, IntPtr cancellable, IntPtr error);
    [DllImport(Gio)] private static extern IntPtr g_dbus_node_info_new_for_xml(string xml, IntPtr error);
    [DllImport(Gio)] private static extern IntPtr g_dbus_node_info_lookup_interface(IntPtr node, string name);
    [DllImport(Gio)] private static extern uint g_dbus_connection_register_object(IntPtr connection, string path, IntPtr info, IntPtr vtable, IntPtr data, IntPtr destroy, IntPtr error);
    [DllImport(Gio)] private static extern IntPtr g_dbus_connection_get_unique_name(IntPtr connection);
    [DllImport(Gio)] private static extern IntPtr g_dbus_connection_call_sync(IntPtr connection, string bus, string path, string iface, string method, IntPtr parameters, IntPtr reply, int flags, int timeout, IntPtr cancellable, IntPtr error);
    [DllImport(Gio)] private static extern void g_dbus_method_invocation_return_value(IntPtr invocation, IntPtr value);
    [DllImport(Gio)] private static extern void g_dbus_method_invocation_return_dbus_error(IntPtr invocation, string name, string message);
    [DllImport(GLib)] private static extern IntPtr g_variant_type_new(string type);
    [DllImport(GLib)] private static extern void g_variant_type_free(IntPtr type);
    [DllImport(GLib)] private static extern IntPtr g_variant_parse(IntPtr type, string text, IntPtr limit, IntPtr end, IntPtr error);
    [DllImport(GLib)] private static extern IntPtr g_variant_ref_sink(IntPtr variant);
    [DllImport(GLib)] private static extern IntPtr g_variant_ref(IntPtr variant);
    [DllImport(GLib)] private static extern void g_variant_unref(IntPtr variant);
    [DllImport(GLib)] private static extern IntPtr g_variant_new_string(string text);
    [DllImport(GLib)] private static extern IntPtr g_variant_new_boolean(int value);
    [DllImport(GLib)] private static extern IntPtr g_variant_new_tuple(IntPtr[] children, nuint count);
}
