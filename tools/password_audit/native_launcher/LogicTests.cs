using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Sikkerheit.PasswordAudit.Launcher
{
    // Compiled as a separate AnyCPU model harness, never shipped in the Windows
    // bundle. It calls pure parsers/argv/ACL models only, no Win32 or child process.
    internal static class LogicTests
    {
        private static int assertions;
        private static readonly string Pin = new string('a', 64);
        private const string Organization = "00000000-0000-4000-8000-000000000001";

        private static void Check(bool value)
        {
            assertions++;
            if (!value) throw new InvalidOperationException("logic_model_failed");
        }

        private static void Reject(Action action)
        {
            bool rejected = false;
            try { action(); } catch (Exception) { rejected = true; }
            Check(rejected);
        }

        private static byte[] Sid(uint final)
        {
            byte[] bytes = new byte[12];
            bytes[0] = 1; bytes[1] = 1; bytes[7] = 5;
            Array.Copy(BitConverter.GetBytes(final), 0, bytes, 8, 4);
            return bytes;
        }

        private static byte[] Descriptor(uint owner, uint member, uint access, byte type)
        {
            byte[] bytes = new byte[60];
            bytes[0] = 1;
            Array.Copy(BitConverter.GetBytes((ushort)0x8004), 0, bytes, 2, 2);
            Array.Copy(BitConverter.GetBytes(20u), 0, bytes, 4, 4);
            Array.Copy(BitConverter.GetBytes(32u), 0, bytes, 16, 4);
            Array.Copy(Sid(owner), 0, bytes, 20, 12);
            bytes[32] = 2;
            Array.Copy(BitConverter.GetBytes((ushort)28), 0, bytes, 34, 2);
            Array.Copy(BitConverter.GetBytes((ushort)1), 0, bytes, 36, 2);
            bytes[40] = type;
            Array.Copy(BitConverter.GetBytes((ushort)20), 0, bytes, 42, 2);
            Array.Copy(BitConverter.GetBytes(access), 0, bytes, 44, 4);
            Array.Copy(Sid(member), 0, bytes, 48, 12);
            return bytes;
        }

        private static byte[] Attribute(byte[] oid, string text)
        {
            byte[] value = Encoding.UTF8.GetBytes(text);
            List<byte> attribute = new List<byte>(new byte[] { 6, (byte)oid.Length });
            attribute.AddRange(oid); attribute.Add(12); attribute.Add((byte)value.Length); attribute.AddRange(value);
            List<byte> result = new List<byte>(new byte[] { 48, (byte)attribute.Count });
            result.AddRange(attribute); return result.ToArray();
        }

        private static byte[] Name(params byte[][] attributes)
        {
            List<byte> values = new List<byte>();
            foreach (byte[] attribute in attributes)
            {
                values.Add(49); values.Add((byte)attribute.Length); values.AddRange(attribute);
            }
            List<byte> result = new List<byte>(new byte[] { 48, (byte)values.Count });
            result.AddRange(values); return result.ToArray();
        }

        private static int Main(string[] args)
        {
            Arguments verify = Arguments.Parse(new string[] { "--manifest-sha256", Pin });
            Check(verify.Mode == "--verify-only");
            Arguments run = Arguments.Parse(new string[] { "--manifest-sha256", Pin, "--run", "--engagement-approved",
                "--organization-id", Organization, "--language", "nn" });
            Check(run.Organization == Organization && run.Language == "nn");
            Arguments request = Arguments.Parse(new string[] { "--manifest-sha256", Pin, "--run", "--engagement-approved",
                "--session-request", "C:\\Users\\User\\Downloads\\request & literal%.json" });
            Check(request.Request.EndsWith("request & literal%.json", StringComparison.Ordinal));
            foreach (string[] bad in new string[][] {
                new string[] { "--manifest-sha256", Pin, "--manifest-sha256", Pin },
                new string[] { "--manifest-sha256", Pin, "--run" },
                new string[] { "--manifest-sha256", Pin, "--verify-only", "--qualify-console" },
                new string[] { "--manifest-sha256", Pin, "--organization-id", Organization },
                new string[] { "--manifest-sha256", Pin, "--qualify-console", "--engagement-approved" },
                new string[] { "--manifest-sha256", Pin, "--run", "--engagement-approved", "--session-request", "C:\\a", "--language", "en" },
                new string[] { "--manifest-sha256", Pin, "--run", "--engagement-approved", "--session-request", "C:\\a", "--organization-id", Organization },
                new string[] { "--manifest-sha256", Pin, "--unknown" }
            }) { string[] selected = bad; Reject(delegate { Arguments.Parse(selected); }); }
            foreach (string path in new string[] { "relative.json", "\\\\host\\share\\request", "C:\\a\" --run", "C:\\a\n.json", "C:\\a\\", "\u00c5:\\request.json" })
            {
                string selected = path;
                Reject(delegate { Arguments.Parse(new string[] { "--manifest-sha256", Pin, "--run", "--engagement-approved", "--session-request", selected }); });
            }
            Check(Guard.Uuid(Organization));
            Check(!Guard.Uuid("00000000-0000-0000-0000-000000000000"));
            Check(!Guard.Uuid("00000000-0000-4000-8000-00000000000A"));
            Check(Arguments.Quote("C:\\a b\\") == "\"C:\\a b\\\\\"");
            Check(Arguments.Quote("a\"b") == "\"a\\\"b\"");
            Check(Arguments.Quote("&%literal") == "\"&%literal\"");
            Check(!Array.Exists(request.PythonArguments("ROOT"), delegate(string value) { return value == "--organization-id"; }));
            Check(Array.Exists(request.PythonArguments("ROOT"), delegate(string value) { return value == "--session-request"; }));

            object parsed = StrictJson.Parse(Encoding.UTF8.GetBytes("{\"x\":[true,false,null,-1,\"\\u00e9\"]}"));
            Check(parsed is Dictionary<string, object>);
            foreach (string bad in new string[] { "{\"x\":1,\"x\":2}", "[1,]", "{\"x\":01}", "NaN", "1.0", "true false", "\"\\ud800\"",
                new string('[', 14) + "0" + new string(']', 14), "\"" + new string('x', 4097) + "\"" })
            { string selected = bad; Reject(delegate { StrictJson.Parse(Encoding.UTF8.GetBytes(selected)); }); }
            Reject(delegate { StrictJson.Parse(new byte[] { 0xff }); });
            Check(BundleManifest.Member("app/password_audit/session_request.py"));
            foreach (string name in new string[] { "../a", "a//b", "/a", "a/./b", "a\\b", "a:b", "a b", "" }) Check(!BundleManifest.Member(name));

            HeldPaths.ValidateSecurityDescriptor(Descriptor(18, 18, 0x1f01ff, 0), "S-1-5-21"); assertions++;
            HeldPaths.ValidateSecurityDescriptor(Descriptor(21, 21, 0x1f01ff, 0), "S-1-5-21"); assertions++;
            HeldPaths.ValidateSecurityDescriptor(Descriptor(21, 32, 0x120089, 0), "S-1-5-21"); assertions++;
            HeldPaths.ValidateSecurityDescriptor(Descriptor(21, 32, 0x1f01ff, 1), "S-1-5-21"); assertions++;
            byte[] freeCapacity = new byte[64]; Array.Copy(Descriptor(21, 21, 2, 0), freeCapacity, 60);
            Array.Copy(BitConverter.GetBytes((ushort)32), 0, freeCapacity, 34, 2);
            HeldPaths.ValidateSecurityDescriptor(freeCapacity, "S-1-5-21"); assertions++;
            byte[] truncatedAce = Descriptor(21, 21, 2, 0); Array.Copy(BitConverter.GetBytes((ushort)24), 0, truncatedAce, 42, 2);
            Reject(delegate { HeldPaths.ValidateSecurityDescriptor(truncatedAce, "S-1-5-21"); });
            foreach (uint access in new uint[] { 2, 4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000 })
            { uint selected = access; Reject(delegate { HeldPaths.ValidateSecurityDescriptor(Descriptor(21, 32, selected, 0), "S-1-5-21"); }); }
            foreach (byte type in new byte[] { 2, 5, 6, 9, 10, 11 })
            { byte selected = type; Reject(delegate { HeldPaths.ValidateSecurityDescriptor(Descriptor(21, 21, 0x1f01ff, selected), "S-1-5-21"); }); }
            Reject(delegate { HeldPaths.ValidateSecurityDescriptor(Descriptor(32, 21, 2, 0), "S-1-5-21"); });
            byte[] noDacl = Descriptor(21, 21, 2, 0); Array.Clear(noDacl, 16, 4);
            Reject(delegate { HeldPaths.ValidateSecurityDescriptor(noDacl, "S-1-5-21"); });
            byte[] malformedSid = Descriptor(21, 21, 2, 0); malformedSid[49] = 15;
            Reject(delegate { HeldPaths.ValidateSecurityDescriptor(malformedSid, "S-1-5-21"); });

            byte[] oid = new byte[] { 85, 4, 10 };
            Check(Authenticode.RevocationChecks == 0 && Authenticode.ProviderFlags == 0x1010);
            Check(Authenticode.Organization(Name(Attribute(oid, "Python Software Foundation"))) == "Python Software Foundation");
            Check(Authenticode.Organization(Name(Attribute(oid, "Other publisher"))) == "Other publisher");
            Reject(delegate { Authenticode.Organization(Name(Attribute(new byte[] { 85, 4, 3 }, "O=Python Software Foundation"))); });
            Reject(delegate { Authenticode.Organization(Name(Attribute(oid, "Python Software Foundation"), Attribute(oid, "Other"))); });
            Reject(delegate { Authenticode.Organization(new byte[] { 48, 128, 0, 0 }); });

            Guard.Check(args.Length == 1);
            byte[] manifest = File.ReadAllBytes(args[0]);
            Check(!BundleManifest.Parse(manifest).Ready);
            string content = Encoding.UTF8.GetString(manifest);
            string extra = content.Insert(content.IndexOf('{') + 1, "\"unexpected\":true,");
            Reject(delegate { BundleManifest.Parse(Encoding.UTF8.GetBytes(extra)); });
            string badTrust = content.Replace("\"serverUploadEnabled\": false", "\"serverUploadEnabled\": true");
            Reject(delegate { BundleManifest.Parse(Encoding.UTF8.GetBytes(badTrust)); });
            Console.WriteLine("{\"passed\":true,\"assertions\":" + assertions + ",\"nativeWindowsExecuted\":false}");
            return 0;
        }
    }
}
