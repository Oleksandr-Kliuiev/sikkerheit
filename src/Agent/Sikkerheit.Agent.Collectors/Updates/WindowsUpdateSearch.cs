using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Sikkerheit.Agent.Collectors.Updates;

/// <summary>Only WUA search/getters. The caller must isolate this potentially blocking COM operation.</summary>
[SupportedOSPlatform("windows")]
public static class WindowsUpdateSearch
{
    public static UpdateSearchSnapshot Read(bool online)
    {
        object? session = null, searcher = null, result = null, updates = null, warnings = null;
        var reboot = Reboot();
        var lastSearch = LastSearch();
        var managed = Wsus();
        try
        {
            session = Create("Microsoft.Update.Session");
            Set(session, "ClientApplicationID", "Sikkerheit.UpdateDiagnostics");
            searcher = Call(session, "CreateUpdateSearcher");
            Set(searcher!, "Online", online);
            Set(searcher!, "CanAutomaticallyUpgradeService", false);
            Set(searcher!, "ServerSelection", 0); // ssDefault; no new service registration or policy override.
            Set(searcher!, "IncludePotentiallySupersededUpdates", false);
            result = Call(searcher!, "Search", UpdateDiagnostics.Criteria);
            var code = Number(Get(result!, "ResultCode"));
            var status = code switch { 2 => "succeeded", 3 => "succeeded_with_errors", 5 => "aborted", _ => "failed" };
            warnings = Get(result!, "Warnings");
            var warningCount = Number(Get(warnings!, "Count"));
            updates = Get(result!, "Updates");
            var count = Number(Get(updates!, "Count"));
            if (count is < 0 or > 100000 || warningCount is < 0 or > 1000) throw new InvalidDataException();
            var items = new List<MissingUpdate>();
            var metadataComplete = true;
            for (var index = 0; index < Math.Min(count, UpdateDiagnostics.MaximumUpdates); index++)
            {
                object? update = null;
                try
                {
                    update = Get(updates!, "Item", index);
                    if (Get(update!, "IsInstalled") is not false || Get(update!, "IsHidden") is not false
                        || Number(Get(update!, "Type")) != 1) throw new InvalidDataException();
                    items.Add(ReadUpdate(update!));
                }
                catch { metadataComplete = false; }
                finally { Release(update); }
            }
            return new UpdateSearchSnapshot(status, count, warningCount, metadataComplete, count > UpdateDiagnostics.MaximumUpdates,
                items.ToArray(), reboot, lastSearch, managed, code is 2 or 3 ? null : "wua_search_not_successful");
        }
        catch (Exception error)
        {
            var actual = error is TargetInvocationException { InnerException: { } inner } ? inner : error;
            var code = actual is COMException com ? "wua_hresult_" + unchecked((uint)com.HResult).ToString("x8", CultureInfo.InvariantCulture)
                : "wua_metadata_unavailable";
            return UpdateDiagnostics.Failure("failed", code) with
                { RebootRequired = reboot, LastAutomaticSearchSuccessAt = lastSearch, WsusConfigured = managed };
        }
        finally { Release(warnings); Release(updates); Release(result); Release(searcher); Release(session); }
    }

    private static MissingUpdate ReadUpdate(object update)
    {
        object? identity = null, knowledge = null, categories = null, behavior = null;
        try
        {
            identity = Get(update, "Identity");
            knowledge = Get(update, "KBArticleIDs");
            categories = Get(update, "Categories");
            behavior = Get(update, "InstallationBehavior");
            var kbCount = Number(Get(knowledge!, "Count"));
            var categoryCount = Number(Get(categories!, "Count"));
            if (kbCount is < 0 or > 16 || categoryCount is < 0 or > 100) throw new InvalidDataException();
            var kbs = Enumerable.Range(0, kbCount).Select(index => Convert.ToString(Get(knowledge!, "Item", index), CultureInfo.InvariantCulture)!).ToArray();
            var classifications = new HashSet<string>(StringComparer.Ordinal);
            for (var index = 0; index < categoryCount; index++)
            {
                object? category = null;
                try
                {
                    category = Get(categories!, "Item", index);
                    if (Get(category!, "Type") as string != "UpdateClassification") continue;
                    classifications.Add((Get(category!, "CategoryID") as string)?.ToLowerInvariant() switch
                    {
                        "0fa1201d-4330-4fa8-8ae9-b877473b6441" => "security_updates",
                        "e6cf1350-c01b-414d-a61f-263d14d133b4" => "critical_updates",
                        "e0789628-ce08-4437-be74-2495b842f43b" => "definitions",
                        "28bc880e-0592-4cbf-8f95-c79b17911d5f" => "update_rollups",
                        "3689bdc8-b205-4af4-8d4a-a63924c5e9d5" => "upgrades",
                        "b54e7d24-7add-428f-8b75-90a396fa584f" => "feature_packs", _ => "other",
                    });
                }
                finally { Release(category); }
            }
            var severity = (Get(update, "MsrcSeverity") as string)?.ToLowerInvariant();
            if (severity is not ("critical" or "important" or "moderate" or "low")) severity = "unrated";
            return new MissingUpdate((string)Get(identity!, "UpdateID")!, Number(Get(identity!, "RevisionNumber")),
                (string)Get(update, "Title")!, kbs, severity, classifications.Order(StringComparer.Ordinal).ToArray(),
                Boolean(Get(update, "IsDownloaded")), Boolean(Get(update, "BrowseOnly")),
                Number(Get(behavior!, "RebootBehavior")) switch { 0 => "never", 1 => "always", 2 => "can_request", _ => "unknown" });
        }
        finally { Release(behavior); Release(categories); Release(knowledge); Release(identity); }
    }

    private static bool? Reboot()
    {
        object? value = null;
        try { value = Create("Microsoft.Update.SystemInfo"); return Get(value, "RebootRequired") as bool?; }
        catch { return null; }
        finally { Release(value); }
    }

    private static DateTimeOffset? LastSearch()
    {
        object? auto = null, results = null;
        try
        {
            auto = Create("Microsoft.Update.AutoUpdate"); results = Get(auto, "Results");
            if (Get(results!, "LastSearchSuccessDate") is not DateTime value || value.Year < 2000) return null;
            return new DateTimeOffset(DateTime.SpecifyKind(value, DateTimeKind.Utc));
        }
        catch { return null; }
        finally { Release(results); Release(auto); }
    }

    private static bool? Wsus()
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var policy = root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate");
            using var auto = policy?.OpenSubKey("AU");
            return policy?.GetValue("WUServer") is string server && !string.IsNullOrWhiteSpace(server) && auto?.GetValue("UseWUServer") is 1;
        }
        catch { return null; }
    }

    private static int Number(object? value) => value is int number ? number : throw new InvalidDataException();
    private static bool Boolean(object? value) => value is bool boolean ? boolean : throw new InvalidDataException();
    private static object Create(string name) => Activator.CreateInstance(Type.GetTypeFromProgID(name, true)!)!;
    private static object? Get(object value, string name, params object[] args) => value.GetType().InvokeMember(name, BindingFlags.GetProperty, null, value, args, CultureInfo.InvariantCulture);
    private static object? Call(object value, string name, params object[] args) => value.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, value, args, CultureInfo.InvariantCulture);
    private static void Set(object value, string name, object argument) => value.GetType().InvokeMember(name, BindingFlags.SetProperty, null, value, [argument], CultureInfo.InvariantCulture);
    private static void Release(object? value) { if (value is not null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value); }
}
