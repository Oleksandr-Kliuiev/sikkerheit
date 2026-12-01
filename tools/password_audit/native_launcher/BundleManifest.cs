using System;
using System.Collections.Generic;
using System.Globalization;

namespace Sikkerheit.PasswordAudit.Launcher
{
    internal sealed class BundleManifest
    {
        internal bool Ready;
        internal readonly Dictionary<string, FilePin> Files = new Dictionary<string, FilePin>(StringComparer.OrdinalIgnoreCase);

        internal sealed class FilePin
        {
            internal string Sha;
            internal long Size;
        }

        internal static Dictionary<string, object> Object(object value)
        {
            Dictionary<string, object> result = value as Dictionary<string, object>;
            Guard.Check(result != null);
            return result;
        }

        private static void Fields(Dictionary<string, object> value, params string[] expected)
        {
            Guard.Check(value.Count == expected.Length);
            foreach (string field in expected) Guard.Check(value.ContainsKey(field));
        }

        private static string Text(Dictionary<string, object> value, string field)
        {
            string result = value[field] as string;
            Guard.Check(result != null);
            return result;
        }

        private static bool Boolean(Dictionary<string, object> value, string field)
        {
            Guard.Check(value[field] is bool);
            return (bool)value[field];
        }

        internal static bool Member(string value)
        {
            if (value == null || value.Length == 0 || value.Length > 180 || value[0] == '/') return false;
            foreach (char character in value)
                if (!(character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' ||
                    character >= '0' && character <= '9' || "_./-".IndexOf(character) >= 0)) return false;
            foreach (string part in value.Split('/')) if (part == "" || part == "." || part == "..") return false;
            return true;
        }

        internal static BundleManifest Parse(byte[] raw)
        {
            Dictionary<string, object> value = Object(StrictJson.Parse(raw));
            Fields(value, "schemaVersion", "runtime", "files", "sourceDigest", "gates", "readyForRealExports", "trust", "releaseReview");
            Guard.Check(Text(value, "schemaVersion") == "password-runtime-bundle-v2" && Guard.Digest(Text(value, "sourceDigest")));
            Dictionary<string, object> runtime = Object(value["runtime"]);
            Fields(runtime, "provider", "version", "architecture", "archiveSha256", "licenseSha256", "sourceLockSha256", "publisherSigstoreVerified");
            Guard.Check(Text(runtime, "provider") == "Python Software Foundation" && Text(runtime, "architecture") == "AMD64");
            string[] version = Text(runtime, "version").Split('.');
            int patch;
            Guard.Check(version.Length == 3 && version[0] == "3" && version[1] == "14" &&
                version[2].Length >= 1 && version[2].Length <= 2 && version[2][0] != '0' &&
                Int32.TryParse(version[2], NumberStyles.None, CultureInfo.InvariantCulture, out patch) && patch >= 1 && patch <= 99);
            foreach (string field in new string[] { "archiveSha256", "licenseSha256", "sourceLockSha256" })
                Guard.Check(Guard.Digest(Text(runtime, field)));
            Boolean(runtime, "publisherSigstoreVerified");

            BundleManifest result = new BundleManifest();
            Dictionary<string, object> gates = Object(value["gates"]);
            Fields(gates, "nativeConsoleQualified", "realExportFormatsQualified", "productionDependencyApproved", "retentionProcessApproved");
            bool all = true;
            foreach (string key in gates.Keys) all = Boolean(gates, key) && all;
            result.Ready = Boolean(value, "readyForRealExports");
            Guard.Check(result.Ready == all);
            ValidateTrust(Object(value["trust"]));
            if (result.Ready) ValidateReview(Object(value["releaseReview"]));
            else Guard.Check(value["releaseReview"] == null);

            Dictionary<string, object> files = Object(value["files"]);
            Guard.Check(files.Count >= 30 && files.Count <= 100);
            long total = 0;
            foreach (KeyValuePair<string, object> row in files)
            {
                Guard.Check(Member(row.Key) && !String.Equals(row.Key, "manifest.json", StringComparison.OrdinalIgnoreCase) &&
                    !result.Files.ContainsKey(row.Key));
                Dictionary<string, object> pin = Object(row.Value);
                Fields(pin, "sha256", "size");
                Guard.Check(Guard.Digest(Text(pin, "sha256")) && pin["size"] is long);
                long size = (long)pin["size"];
                Guard.Check(size >= 0 && size <= 33554432);
                total += size;
                result.Files.Add(row.Key, new FilePin { Sha = Text(pin, "sha256"), Size = size });
            }
            Guard.Check(total <= 67108864);
            foreach (string required in new string[] { "runtime/python.exe", "runtime/python314.dll", "runtime/python314.zip",
                "runtime/python314._pth", "runtime/LICENSE.txt", "Run-PasswordAudit.ps1", "Sikkerheit.PasswordAudit.exe",
                "app/password_audit/runtime_entry.py", "app/password_audit/runtime_manifest.py", "app/password_audit/session.py",
                "notices/python-3.14.10-sbom.spdx.json" }) Guard.Check(result.Files.ContainsKey(required));
            Guard.Check(result.Files["runtime/LICENSE.txt"].Sha == Text(runtime, "licenseSha256") &&
                result.Files["Sikkerheit.PasswordAudit.exe"].Size > 0 && result.Files["Sikkerheit.PasswordAudit.exe"].Size <= 2097152);
            return result;
        }

        private static void ValidateTrust(Dictionary<string, object> trust)
        {
            Fields(trust, "resultKind", "resultSignature", "csvAuthenticity", "exportFreshness", "serverUploadEnabled",
                "serverAssessmentApplied", "remediationVerified", "mfaAssessed");
            Guard.Check(Text(trust, "resultKind") == "operator_provided_local_self_report" && Text(trust, "resultSignature") == "unsigned" &&
                Text(trust, "csvAuthenticity") == "not_verified" && Text(trust, "exportFreshness") == "not_verified");
            foreach (string flag in new string[] { "serverUploadEnabled", "serverAssessmentApplied", "remediationVerified", "mfaAssessed" })
                Guard.Check(!Boolean(trust, flag));
        }

        private static void ValidateReview(Dictionary<string, object> review)
        {
            Fields(review, "candidateManifestSha256", "nativeEvidenceSha256", "formatMatrixSha256", "ownerDecisionSha256", "qualifiedApplications", "approvedAt");
            foreach (string pin in new string[] { "candidateManifestSha256", "nativeEvidenceSha256", "formatMatrixSha256", "ownerDecisionSha256" })
                Guard.Check(Guard.Digest(Text(review, pin)));
            DateTime approved;
            Guard.Check(DateTime.TryParseExact(Text(review, "approvedAt"), "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out approved));
            List<object> applications = review["qualifiedApplications"] as List<object>;
            Guard.Check(applications != null && applications.Count >= 1 && applications.Count <= 32);
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.Ordinal);
            foreach (object application in applications)
            {
                string name = application as string;
                Guard.Check(name != null && name.Length >= 1 && name.Length <= 32 && name[0] >= 'a' && name[0] <= 'z' && !seen.ContainsKey(name));
                foreach (char character in name) Guard.Check(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '_');
                seen.Add(name, true);
            }
        }

        internal static BundleManifest Verify(HeldPaths held, string expected)
        {
            HeldFile manifestFile = held.LockFile("manifest.json");
            Guard.Check(manifestFile.Sha256() == expected);
            BundleManifest manifest = Parse(manifestFile.Bytes(262144));
            Dictionary<string, bool> inventory = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            inventory.Add("manifest.json", true);
            foreach (KeyValuePair<string, FilePin> row in manifest.Files)
            {
                HeldFile file = held.LockFile(row.Key);
                Guard.Check(file.Stream.Length == row.Value.Size && file.Sha256() == row.Value.Sha);
                inventory.Add(row.Key, true);
                if (row.Key == "runtime/python.exe") held.Python = file;
            }
            held.AssertClosedInventory(inventory);
            Guard.Check(held.Python != null);
            return manifest;
        }
    }
}
