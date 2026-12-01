using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Sikkerheit.PasswordAudit.Launcher
{
    internal static class Authenticode
    {
        internal const uint RevocationChecks = 0;
        internal const uint ProviderFlags = 0x1010; // REVOCATION_CHECK_NONE | CACHE_ONLY_URL_RETRIEVAL.
        [StructLayout(LayoutKind.Sequential)]
        private struct TrustFile
        {
            internal uint Size;
            internal IntPtr Path;
            internal IntPtr Handle;
            internal IntPtr KnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TrustData
        {
            internal uint Size;
            internal IntPtr PolicyCallback, SipClient;
            internal uint UiChoice, RevocationChecks, UnionChoice;
            internal IntPtr File;
            internal uint StateAction;
            internal IntPtr State, Url;
            internal uint ProviderFlags, UiContext;
            internal IntPtr SignatureSettings;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProviderSigner
        {
            internal uint Size;
            internal System.Runtime.InteropServices.ComTypes.FILETIME VerifiedAt;
            internal uint CertificateCount;
            internal IntPtr Certificates;
            internal uint SignerType;
            internal IntPtr Signer;
            internal uint Error;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProviderCertificate
        {
            internal uint Size;
            internal IntPtr Context;
        }

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr data, uint signer, bool counterSigner, uint counterSignerIndex);

        internal static void Verify(HeldFile file)
        {
            Guard.Check(file != null && !file.Handle.IsInvalid && !file.Handle.IsClosed);
            Guid action = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
            IntPtr path = Marshal.StringToHGlobalUni(file.Path);
            IntPtr details = IntPtr.Zero;
            TrustData data = new TrustData();
            data.Size = (uint)Marshal.SizeOf(typeof(TrustData));
            data.UiChoice = 2; // WTD_UI_NONE; never show publisher or administrator dialogs.
            data.UnionChoice = 1; // WTD_CHOICE_FILE.
            data.RevocationChecks = RevocationChecks;
            // Preserve signature/chain/EKU verification without requiring a newly
            // populated CRL cache. Revocation freshness is not qualified; no new
            // network retrieval is performed by this launcher.
            data.ProviderFlags = ProviderFlags;
            data.StateAction = 1; // WTD_STATEACTION_VERIFY.
            try
            {
                TrustFile input = new TrustFile();
                input.Size = (uint)Marshal.SizeOf(typeof(TrustFile));
                input.Path = path;
                input.Handle = file.Handle.DangerousGetHandle();
                details = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(TrustFile)));
                Marshal.StructureToPtr(input, details, false);
                data.File = details;
                Guard.Check(WinVerifyTrust(new IntPtr(-1), ref action, ref data) == 0 && data.State != IntPtr.Zero);
                IntPtr provider = WTHelperProvDataFromStateData(data.State);
                Guard.Check(provider != IntPtr.Zero);
                IntPtr signerAddress = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
                Guard.Check(signerAddress != IntPtr.Zero);
                ProviderSigner signer = (ProviderSigner)Marshal.PtrToStructure(signerAddress, typeof(ProviderSigner));
                Guard.Check(signer.Size >= Marshal.SizeOf(typeof(ProviderSigner)) && signer.CertificateCount >= 1 &&
                    signer.CertificateCount <= 32 && signer.Certificates != IntPtr.Zero && signer.Error == 0);
                ProviderCertificate certificate = (ProviderCertificate)Marshal.PtrToStructure(signer.Certificates, typeof(ProviderCertificate));
                Guard.Check(certificate.Size >= Marshal.SizeOf(typeof(ProviderCertificate)) && certificate.Context != IntPtr.Zero);
                using (X509Certificate2 leaf = new X509Certificate2(certificate.Context))
                    Guard.Check(Organization(leaf.SubjectName.RawData) == "Python Software Foundation");
            }
            finally
            {
                int closed = 0;
                try
                {
                    if (data.State != IntPtr.Zero)
                    {
                        data.StateAction = 2; // WTD_STATEACTION_CLOSE, including verification failure.
                        closed = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                    }
                }
                finally
                {
                    if (details != IntPtr.Zero) Marshal.FreeHGlobal(details);
                    Marshal.FreeHGlobal(path);
                }
                Guard.Check(closed == 0);
            }
        }

        private sealed class Der
        {
            private readonly byte[] raw;
            private int position;
            private readonly int end;
            internal int Tag;

            internal Der(byte[] bytes) { Guard.Check(bytes != null && bytes.Length <= 4096); raw = bytes; end = bytes.Length; }
            private Der(byte[] bytes, int first, int last, int tag) { raw = bytes; position = first; end = last; Tag = tag; }
            internal bool More { get { return position < end; } }
            internal Der Read()
            {
                Guard.Check(position + 2 <= end);
                int tag = raw[position++];
                int length = raw[position++];
                if ((length & 128) != 0)
                {
                    int count = length & 127;
                    Guard.Check(count >= 1 && count <= 2 && position + count <= end && raw[position] != 0);
                    length = 0;
                    for (int index = 0; index < count; index++) length = length * 256 + raw[position++];
                    Guard.Check(length >= 128);
                }
                Guard.Check(position + length <= end);
                Der result = new Der(raw, position, position + length, tag);
                position += length;
                return result;
            }
            internal byte[] Bytes()
            {
                byte[] value = new byte[end - position];
                Array.Copy(raw, position, value, 0, value.Length);
                return value;
            }
        }

        internal static string Organization(byte[] encoded)
        {
            Der wrapper = new Der(encoded);
            Der name = wrapper.Read();
            Guard.Check(name.Tag == 0x30 && !wrapper.More);
            string organization = null;
            int count = 0;
            while (name.More)
            {
                Der set = name.Read();
                Guard.Check(set.Tag == 0x31);
                while (set.More)
                {
                    Guard.Check(++count <= 64);
                    Der attribute = set.Read();
                    Guard.Check(attribute.Tag == 0x30);
                    Der identifier = attribute.Read();
                    Der value = attribute.Read();
                    Guard.Check(identifier.Tag == 6 && !attribute.More);
                    byte[] oid = identifier.Bytes();
                    if (oid.Length != 3 || oid[0] != 0x55 || oid[1] != 4 || oid[2] != 10) continue;
                    Guard.Check(organization == null);
                    byte[] bytes = value.Bytes();
                    if (value.Tag == 0x0c) organization = new UTF8Encoding(false, true).GetString(bytes);
                    else if (value.Tag == 0x1e) organization = new UnicodeEncoding(true, false, true).GetString(bytes);
                    else if (value.Tag == 0x13 || value.Tag == 0x16)
                    {
                        foreach (byte character in bytes) Guard.Check(character >= 32 && character <= 126);
                        organization = Encoding.ASCII.GetString(bytes);
                    }
                    else throw new InvalidOperationException();
                }
            }
            Guard.Check(organization != null);
            return organization;
        }
    }
}
