using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Sikkerheit.Host.Platform;

/// <summary>VPS alternative: encrypted PKCS#12 on a read-only secret mount. Software keys are not HSM keys.</summary>
public sealed class FileClientAssertion(string clientId, string certificateFile, string passwordFile, TimeProvider clock)
    : IClientAssertion
{
    public Task<string> CreateAsync(string tokenEndpoint, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!Uri.TryCreate(tokenEndpoint, UriKind.Absolute, out var uri) || uri.Scheme != "https")
            throw new InvalidOperationException("The token endpoint must use HTTPS");
        using var certificate = PrivateMaterial.Certificate(certificateFile, passwordFile);
        using var key = certificate.GetRSAPrivateKey()!;
        var now = clock.GetUtcNow();
        var header = KeyVaultClientAssertion.Base64Url(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string>
        {
            ["alg"] = "PS256", ["typ"] = "JWT", ["x5t#S256"] = KeyVaultClientAssertion.Base64Url(SHA256.HashData(certificate.RawData)),
        }));
        var body = KeyVaultClientAssertion.Base64Url(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["aud"] = tokenEndpoint, ["iss"] = clientId, ["sub"] = clientId, ["jti"] = Guid.NewGuid().ToString(),
            ["nbf"] = now.ToUnixTimeSeconds(), ["iat"] = now.ToUnixTimeSeconds(), ["exp"] = now.AddMinutes(5).ToUnixTimeSeconds(),
        }));
        var input = header + "." + body;
        return Task.FromResult(input + "." + KeyVaultClientAssertion.Base64Url(key.SignData(Encoding.ASCII.GetBytes(input),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pss)));
    }
}
