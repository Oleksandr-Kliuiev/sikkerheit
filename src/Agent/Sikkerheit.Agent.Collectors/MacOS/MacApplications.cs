using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;

namespace Sikkerheit.Agent.Collectors.MacOS;

/// <summary>Only top-level, regular application bundles in /Applications. Never execute a bundle or visit user directories.</summary>
internal static partial class MacApplications
{
    private const string Core = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private const uint Utf8 = 0x08000100;

    [LibraryImport(Core)]
    private static partial nint CFURLCreateFromFileSystemRepresentation(nint allocator, byte[] bytes, nint length, byte isDirectory);
    [LibraryImport(Core)]
    private static partial nint CFBundleCopyInfoDictionaryForURL(nint url);
    [LibraryImport(Core)]
    private static partial nint CFDictionaryGetValue(nint dictionary, nint key);
    [LibraryImport(Core, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint CFStringCreateWithCString(nint allocator, string text, uint encoding);
    [LibraryImport(Core)]
    private static partial nuint CFStringGetTypeID();
    [LibraryImport(Core)]
    private static partial nuint CFGetTypeID(nint value);
    [LibraryImport(Core)]
    private static partial byte CFStringGetCString(nint str, [Out] byte[] buffer, nint length, uint encoding);
    [LibraryImport(Core)]
    private static partial void CFRelease(nint obj);

    private static string? Text(nint dict, string name)
    {
        var key = CFStringCreateWithCString(0, name, Utf8);
        if (key == 0) return null;
        try
        {
            var value = CFDictionaryGetValue(dict, key);
            if (value == 0 || CFGetTypeID(value) != CFStringGetTypeID()) return null;
            var bytes = new byte[1024];
            if (CFStringGetCString(value, bytes, bytes.Length, Utf8) == 0) return null;
            return Encoding.UTF8.GetString(bytes, 0, Array.IndexOf(bytes, (byte)0));
        }
        finally { CFRelease(key); }
    }

    private static JsonObject? Product(DirectoryInfo bundle)
    {
        var contents = new DirectoryInfo(Path.Combine(bundle.FullName, "Contents"));
        var info = new FileInfo(Path.Combine(contents.FullName, "Info.plist"));
        if (bundle.LinkTarget != null || contents.LinkTarget != null || info.LinkTarget != null ||
            !info.Exists || info.Length > 2097152) return null;
        var path = Encoding.UTF8.GetBytes(bundle.FullName);
        var url = CFURLCreateFromFileSystemRepresentation(0, path, path.Length, 1);
        if (url == 0) return null;
        try
        {
            var dictionary = CFBundleCopyInfoDictionaryForURL(url);
            if (dictionary == 0) return null;
            try
            {
                var id = Text(dictionary, "CFBundleIdentifier");
                if (id is not { Length: > 0 and <= 160 } || id.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '_' or '-'))) return null;
                return new JsonObject
                {
                    ["bundleId"] = id,
                    ["name"] = DeviceHealth.Label(Text(dictionary, "CFBundleName"), 100) ?? DeviceHealth.Label(id, 100) ?? "App",
                    ["version"] = DeviceHealth.Label(Text(dictionary, "CFBundleShortVersionString"), 64),
                };
            }
            finally { CFRelease(dictionary); }
        }
        finally { CFRelease(url); }
    }

    public static CollectorOutcome Read(CancellationToken ct)
    {
        if (!OperatingSystem.IsMacOS()) return CollectorOutcome.Unavailable(ReasonCodes.Unsupported);
        var products = new JsonArray();
        var complete = true;
        // Keep space for the other observations even if JSON escaping multiplies the size of the application names.
        var bytes = 0;
        foreach (var app in new DirectoryInfo("/Applications").EnumerateDirectories("*.app").OrderBy(d => d.Name, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            if (products.Count == 250) { complete = false; break; }
            try
            {
                if (Product(app) is not { } product) { complete = false; continue; }
                bytes += Encoding.UTF8.GetByteCount(product.ToJsonString()) + 1;
                if (bytes > 64 * 1024) { complete = false; break; }
                products.Add(product);
            }
            catch (Exception e) when (e is UnauthorizedAccessException or IOException) { complete = false; }
        }
        return CollectorOutcome.Collected(new() { ["complete"] = complete, ["products"] = products });
    }
}
