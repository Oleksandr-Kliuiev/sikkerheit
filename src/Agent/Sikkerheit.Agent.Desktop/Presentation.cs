using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Desktop;

internal sealed record ScopeItem(string Title, string Description);
internal sealed record Presentation(string Title, string Description, string Tone, string ContactLabel, string Contact,
    string CollectionLabel, string Collection, string Updated, string Note, string Help, string Scope, string Status,
    string Exit, string HelpText, string ShowDiagnostic, string Copy, string Copied, string CopyFailed, string CopyAttempt, string Diagnostic,
    string ScopeIntro, string ScopeNote, ScopeItem[] Groups, string Platform)
{
    internal static Presentation Read(string locale, string? sample = null)
    {
        var nn = locale == "nn"; var text = new NorwegianText(nn);
        var now = DateTimeOffset.UtcNow;
        var snapshot = sample is null ? PosixStatusFile.Read() : null;
        var (presence, pid) = sample is null ? Presence() : (ServicePresence.Running, Environment.ProcessId);
        if (presence == ServicePresence.Running && snapshot?.ProcessId != pid) snapshot = null;
        if (sample is not null)
        {
            snapshot = new(1, now, Environment.ProcessId, "0.3.3", "active", "available", true, false, now.AddMinutes(-50), now.AddHours(-20), 1);
            presence = ServicePresence.Running;
            if (sample == "retrying") snapshot = snapshot with { Connection = "retrying" };
            if (sample == "stopped") presence = ServicePresence.Stopped;
            if (sample == "stale") snapshot = snapshot with { PublishedAt = now.AddMinutes(-3) };
            if (sample == "enrollment") snapshot = snapshot with { State = "unenrolled" };
            if (sample == "scanning") snapshot = snapshot with { Scanning = true };
        }
        var view = text.Present(snapshot, presence, now);
        string Pick(string nb, string nynorsk) => nn ? nynorsk : nb;
        var mac = OperatingSystem.IsMacOS(); var platform = mac ? "macOS" : "Linux";
        ScopeItem[] groups = [
            new(platform + Pick(" og oppdateringer", " og oppdateringar"), Pick("OS-versjon, oppdateringsnivå og behov for omstart.", "OS-versjon, oppdateringar og behov for omstart.")),
            new(Pick("Beskyttelse", "Vern"), mac ? Pick("Status for FileVault, brannmur og systembeskyttelse.", "Status for FileVault, brannmur og systemvern.") : Pick("Diskkryptering, brannmur og sikkerhetsoppdateringer.", "Diskkryptering, brannmur og tryggleiksoppdateringar.")),
            new(Pick("Sikkerhetsinnstillinger", "Tryggleiksinnstillingar"), Pick("Tekniske innstillinger for tilgang og enhetsbeskyttelse.", "Tekniske innstillingar for tilgang og einingsvern.")),
            new(Pick("Installerte programmer", "Installerte program"), Pick("Programnavn og versjoner for aktualitetskontroll.", "Programnamn og versjonar for aktualitetskontroll."))];
        return new(view.Title, view.Description, view.Tone.ToString().ToLowerInvariant(), text.Contact, text.Time(view.Snapshot?.LastCheckInAt),
            text.Collection, text.Time(view.Snapshot?.LastScanAt), text.Updated(view.Snapshot?.PublishedAt), text.AssessmentNote,
            text.Help, text.Scope, text.StatusLabel, text.Exit, text.HelpText, text.ShowDiagnostic, text.Copy, text.Copied,
            OperatingSystem.IsMacOS() ? text.CopyFailed.Replace("Ctrl+C", "⌘C", StringComparison.Ordinal) : text.CopyFailed,
            text.CopyAttempt, text.Diagnostic(view),
            text.ScopeIntro, text.ScopeNote, groups, platform);
    }

    private static (ServicePresence State, int Pid) Presence()
    {
        var mac = OperatingSystem.IsMacOS();
        var installed = File.Exists(mac ? "/Library/LaunchDaemons/no.vardahei.sikkerheit.agent.plist" : "/usr/lib/systemd/system/sikkerheit-agent.service") ||
            !mac && File.Exists("/etc/systemd/system/sikkerheit-agent.service");
        if (!installed) return (ServicePresence.Missing, 0);
        try
        {
            var start = new ProcessStartInfo(mac ? "/bin/launchctl" : "/usr/bin/systemctl") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var arg in mac ? new[] { "print", "system/no.vardahei.sikkerheit.agent" } : ["show", "sikkerheit-agent.service", "--property=LoadState,ActiveState,MainPID"])
                start.ArgumentList.Add(arg);
            using var process = Process.Start(start)!;
            var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(2000)) { process.Kill(); return (ServicePresence.Unknown, 0); }
            Task.WaitAll(stdout, stderr);
            var value = stdout.Result;
            if (process.ExitCode != 0 || value.Length > 16384) return (ServicePresence.Unknown, 0);
            var match = Regex.Match(value, mac ? @"\bpid = ([0-9]+)" : @"(?m)^MainPID=([0-9]+)$", RegexOptions.CultureInvariant);
            var pid = match.Success && int.TryParse(match.Groups[1].Value, CultureInfo.InvariantCulture, out var parsed) ? parsed : 0;
            var running = mac ? Regex.IsMatch(value, @"\bstate = running\b") : value.Split('\n').Contains("ActiveState=active");
            return (running && pid > 0 ? ServicePresence.Running : ServicePresence.Stopped, pid);
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException)
        { return (ServicePresence.Unknown, 0); }
    }
}
