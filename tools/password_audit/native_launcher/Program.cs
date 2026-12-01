using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text;

[assembly: AssemblyVersion("1.0.0.0")]
[assembly: TargetFramework(".NETFramework,Version=v4.8")]

namespace Sikkerheit.PasswordAudit.Launcher
{
    internal static class Guard
    {
        internal static void Check(bool value)
        {
            if (!value) throw new InvalidOperationException();
        }

        internal static bool Digest(string value)
        {
            if (value == null || value.Length != 64) return false;
            foreach (char character in value)
                if (!(character >= '0' && character <= '9' || character >= 'a' && character <= 'f')) return false;
            return true;
        }

        internal static bool AsciiLetter(char value)
        {
            return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z';
        }

        internal static bool Uuid(string value)
        {
            Guid parsed;
            return value != null && value.Length == 36 && Guid.TryParseExact(value, "D", out parsed) &&
                parsed.ToString("D") == value && "12345678".IndexOf(value[14]) >= 0 && "89ab".IndexOf(value[19]) >= 0;
        }
    }

    internal sealed class Arguments
    {
        internal string ManifestSha;
        internal string Mode = "--verify-only";
        internal string Organization;
        internal string Request;
        internal string Language;
        internal bool Engagement;

        internal static Arguments Parse(string[] arguments)
        {
            Arguments result = new Arguments();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.Ordinal);
            bool modeSet = false;
            Guard.Check(arguments.Length <= 11);
            for (int index = 0; index < arguments.Length; index++)
            {
                string key = arguments[index];
                Guard.Check(!seen.ContainsKey(key));
                seen.Add(key, true);
                if (key == "--verify-only" || key == "--qualify-console" || key == "--run")
                {
                    Guard.Check(!modeSet);
                    modeSet = true;
                    result.Mode = key;
                }
                else if (key == "--engagement-approved") result.Engagement = true;
                else
                {
                    Guard.Check(index + 1 < arguments.Length);
                    string value = arguments[++index];
                    if (key == "--manifest-sha256") result.ManifestSha = value;
                    else if (key == "--organization-id") result.Organization = value;
                    else if (key == "--session-request") result.Request = value;
                    else if (key == "--language") result.Language = value;
                    else throw new InvalidOperationException();
                }
            }
            Guard.Check(Guard.Digest(result.ManifestSha));
            if (result.Mode != "--run")
                Guard.Check(result.Organization == null && result.Request == null && result.Language == null && !result.Engagement);
            else
            {
                Guard.Check(result.Engagement && (result.Organization != null ^ result.Request != null));
                if (result.Organization != null)
                {
                    Guard.Check(Guard.Uuid(result.Organization));
                    if (result.Language == null) result.Language = "nb";
                    Guard.Check(result.Language == "nb" || result.Language == "nn" || result.Language == "en");
                }
                else
                {
                    Guard.Check(result.Language == null && SafeRequest(result.Request));
                }
            }
            return result;
        }

        private static bool SafeRequest(string path)
        {
            if (path == null || path.Length < 4 || path.Length > 4096 || !Guard.AsciiLetter(path[0]) ||
                path[1] != ':' || path[2] != '\\' || path.EndsWith("\\", StringComparison.Ordinal)) return false;
            foreach (char character in path) if (character < 32 || character == 127 || character == '"') return false;
            return true;
        }

        internal string[] PythonArguments(string root)
        {
            List<string> values = new List<string>(new string[] { "-I", "-S", "-B", "-X", "utf8",
                Path.Combine(root, "app", "password_audit", "runtime_entry.py"), Mode, "--manifest-sha256", ManifestSha });
            if (Mode == "--run")
            {
                values.Add("--engagement-approved");
                if (Request != null) { values.Add("--session-request"); values.Add(Request); }
                else
                {
                    values.Add("--organization-id"); values.Add(Organization);
                    values.Add("--language"); values.Add(Language);
                }
            }
            return values.ToArray();
        }

        internal static string Quote(string value)
        {
            StringBuilder quoted = new StringBuilder("\"");
            int backslashes = 0;
            foreach (char character in value)
            {
                if (character == '\\') { backslashes++; continue; }
                if (character == '"') quoted.Append('\\', backslashes * 2 + 1);
                else quoted.Append('\\', backslashes);
                backslashes = 0;
                quoted.Append(character);
            }
            quoted.Append('\\', backslashes * 2);
            return quoted.Append('"').ToString();
        }
    }

    internal static class Program
    {
        internal static ProcessStartInfo Child(string root, Arguments arguments)
        {
            ProcessStartInfo info = new ProcessStartInfo();
            info.FileName = Path.Combine(root, "runtime", "python.exe");
            info.WorkingDirectory = Path.Combine(root, "runtime");
            info.UseShellExecute = false;
            info.CreateNoWindow = false;
            info.ErrorDialog = false;
            info.RedirectStandardInput = false;
            info.RedirectStandardOutput = false;
            info.RedirectStandardError = false;
            List<string> command = new List<string>();
            foreach (string value in arguments.PythonArguments(root)) command.Add(Arguments.Quote(value));
            info.Arguments = String.Join(" ", command.ToArray());
            info.EnvironmentVariables.Clear();
            foreach (string key in new string[] { "SystemRoot", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA" })
            {
                string value = Environment.GetEnvironmentVariable(key);
                if (value != null) info.EnvironmentVariables[key] = value;
            }
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            Guard.Check(!String.IsNullOrEmpty(windows));
            info.EnvironmentVariables["PATH"] = info.WorkingDirectory + ";" + Path.Combine(windows, "System32");
            return info;
        }

        private static int Main(string[] args)
        {
            try
            {
                Arguments arguments = Arguments.Parse(args);
                Guard.Check(Environment.OSVersion.Platform == PlatformID.Win32NT && IntPtr.Size == 8);
                string root = Path.GetDirectoryName(typeof(Program).Assembly.Location);
                using (HeldPaths held = new HeldPaths(root))
                {
                    BundleManifest manifest = BundleManifest.Verify(held, arguments.ManifestSha);
                    if (arguments.Mode == "--run") Guard.Check(manifest.Ready);
                    Authenticode.Verify(held.Python);
                    ConsoleCancelEventHandler keepLocks = delegate(object sender, ConsoleCancelEventArgs cancel) { cancel.Cancel = true; };
                    Console.CancelKeyPress += keepLocks;
                    try
                    {
                        using (Process child = Process.Start(Child(held.Root, arguments)))
                        {
                            Guard.Check(child != null);
                            child.WaitForExit();
                            return child.ExitCode;
                        }
                    }
                    finally { Console.CancelKeyPress -= keepLocks; }
                }
            }
            catch (Exception)
            {
                Console.Error.WriteLine("password_runtime_failed: runtime_preflight_failed");
                return 1;
            }
        }
    }
}
