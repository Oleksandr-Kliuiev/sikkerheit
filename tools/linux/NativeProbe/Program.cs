using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sikkerheit.Agent.Linux;
using Sikkerheit.Agent.Protocol;
using Sikkerheit.Agent.Storage;

if (!OperatingSystem.IsLinux() || args.Length != 2 || args[0] is not ("key-tests" or "state")) return 2;
try
{
    LinuxPrivateFiles.PrivateUmask();
    var root = Path.GetFullPath(args[1]);
    if (args[0] == "state")
    {
        if (LinuxPrivateFiles.EffectiveUid != 0 || root != "/var/lib/sikkerheit-agent") return 2;
        LinuxPrivateFiles.CheckDirectory(root);
        using var key = new LinuxDeviceKeyStore(root).Open();
        var signs = key is not null && key.Sign([1, 2, 3]).Length == 64;
        var cipher = LinuxPrivateFiles.Read(Path.Combine(root, "enrollment.key.linux"), 8192);
        var decrypts = false;
        if (cipher is not null)
        {
            var clear = new LinuxSecretProtector(root).Unprotect(cipher);
            try { decrypts = clear.Length == 48 && Encoding.UTF8.GetString(clear).StartsWith("sikk_", StringComparison.Ordinal); }
            finally { CryptographicOperations.ZeroMemory(clear); }
        }
        var db = new AgentDatabase(Path.Combine(root, "agent.db")); var state = new AgentStateStore(db);
        var buffer = new BatchBuffer(db, state);
        Console.WriteLine(JsonSerializer.Serialize(new { uid = LinuxPrivateFiles.EffectiveUid,
            architecture = RuntimeInformation.ProcessArchitecture.ToString(), cngEquivalentSigns = signs,
            keyThumbprint = key?.PublicKey.Thumbprint(), keyProtection = key?.KeyProtection,
            cipherSha256 = cipher is null ? null : Convert.ToHexStringLower(SHA256.HashData(cipher)), decrypts,
            aesKeyPresent = File.Exists(Path.Combine(root, "enrollment-aes.key")),
            installationId = File.ReadAllText(Path.Combine(root, "installation.id")).Trim(),
            agentState = state.Get("state"), deviceId = state.Get("deviceId"), serviceStarts = state.GetLong("serviceStarts"),
            lastAssignedSequence = state.GetLong("lastAssignedSequence"),
            bootId = File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim(),
            batches = buffer.All().Select(b => new { b.ScanId, b.Sequence, bytes = b.Body.Length,
                sha256 = Convert.ToHexStringLower(SHA256.HashData(b.Body)) }).ToArray() }));
        return 0;
    }
    if (Directory.Exists(root) || File.Exists(root)) throw new IOException("Fresh native probe directory required");
    var checks = new List<string>();
    Directory.CreateDirectory(root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    try
    {
        var store = new LinuxDeviceKeyStore(root);
        string thumb;
        using (var key = store.Create())
        {
            thumb = key.PublicKey.Thumbprint();
            using var verify = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = Base64Url.Decode(key.PublicKey.X), Y = Base64Url.Decode(key.PublicKey.Y) } });
            if (!verify.VerifyData(new byte[] { 1, 2, 3 }, key.Sign([1, 2, 3]), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new CryptographicException();
            checks.Add("native_p256_p1363_sign_verify");
        }
        using (var key = store.Open()) { if (key?.PublicKey.Thumbprint() != thumb) throw new CryptographicException(); checks.Add("persistent_key_reopen"); }
        var protector = new LinuxSecretProtector(root); var secret = RandomNumberGenerator.GetBytes(48);
        var cipher = protector.Protect(secret);
        if (!protector.Unprotect(cipher).SequenceEqual(secret)) throw new CryptographicException();
        checks.Add("aes_gcm_roundtrip");
        var cipherPath = Path.Combine(root, "enrollment.key.linux");
        LinuxPrivateFiles.Create(cipherPath, cipher);
        cipher[^1] ^= 1;
        try { protector.Unprotect(cipher); throw new InvalidOperationException("Tampered cipher accepted"); }
        catch (AuthenticationTagMismatchException) { checks.Add("tampered_cipher_rejected"); }
        var path = Path.Combine(root, "device-key.pkcs8");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
        try { using var unexpected = store.Open(); throw new InvalidOperationException("Broad key ACL accepted"); }
        catch (IOException) { checks.Add("broad_key_permissions_rejected"); }
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        try { using var duplicate = store.Create(); throw new InvalidOperationException("Key overwritten"); }
        catch (IOException) { checks.Add("existing_identity_not_overwritten"); }
        store.Delete(); protector.DeleteSecrets();
        if (store.Open() is not null || File.Exists(Path.Combine(root, "enrollment-aes.key"))) throw new IOException();
        checks.Add("owned_keys_removed");
        var retainedCipher = LinuxPrivateFiles.Read(cipherPath, 8192) ?? throw new IOException();
        try { protector.Unprotect(retainedCipher); throw new InvalidOperationException("Deleted AES key still decrypts"); }
        catch (CryptographicException) { checks.Add("retained_cipher_undecryptable_after_key_deletion"); }
        if (File.Exists(Path.Combine(root, "enrollment-aes.key"))) throw new IOException("Missing AES key was recreated");
        checks.Add("deleted_aes_key_not_recreated"); CryptographicOperations.ZeroMemory(secret);
    }
    finally { Directory.Delete(root, recursive: true); }
    Console.WriteLine(JsonSerializer.Serialize(new { passed = true, uid = LinuxPrivateFiles.EffectiveUid, checks, ownedDirectoryRemoved = !Directory.Exists(root) }));
    return 0;
}
catch (Exception e) { Console.Error.WriteLine("Linux native probe failed: " + e.GetType().Name); return 1; }
