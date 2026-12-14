using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sikkerheit.HostRuntimeAgent;

internal static class SelfTest
{
    internal static void Run()
    {
        using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);var message="sikkerheit-session-v1\nsynthetic-nonce\n"+Guid.NewGuid();
        var encoded=Protocol.Sign(key,message);var signature=Convert.FromBase64String(encoded.Replace('-','+').Replace('_','/')+"==");
        if(signature.Length!=64 || !key.VerifyData(Encoding.UTF8.GetBytes(message),signature,HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation) || key.VerifyData(Encoding.UTF8.GetBytes(message+"x"),signature,
            HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation)) throw new ProbeFailure("self_test_signature");
        var org=Guid.NewGuid();var accepted=0;
        foreach(var url in new[] { "http://127.0.0.1:10443","https://example.invalid:10443","https://8.8.8.8", "https://127.0.0.1/x", "https://user@127.0.0.1" })
        {
            try { Input.Parse(JsonSerializer.SerializeToUtf8Bytes(new { baseUrl=url,organizationId=org,enrollmentKey=new string('x',43),caCertificate="/tmp/synthetic.crt" })); }
            catch(ProbeFailure) { accepted++; }
        }
        if(accepted!=5) throw new ProbeFailure("self_test_url_boundary");
        var batch=Protocol.Batch(Guid.NewGuid(),1,1,new string('a',64),Protocol.Supported,DateTimeOffset.UtcNow);
        using var parsed=JsonDocument.Parse(batch);var rows=parsed.RootElement.GetProperty("observations").EnumerateArray().ToArray();
        if (rows.Length != 36 || !rows.Select(row => row.GetProperty("checkId").GetString()).SequenceEqual(Protocol.Supported)
            || rows[10].GetProperty("collectionStatus").GetString() != "collected"
            || rows[24].GetProperty("collectionStatus").GetString() != "collected"
            || rows[24].GetProperty("evidence").GetProperty("lsaProtectionRunning").GetBoolean()
            || rows.Where(row => row.GetProperty("checkId").GetString() is not ("WIN-011" or "WIN-025"))
                .Any(row => row.GetProperty("collectionStatus").GetString() != "unavailable"
                    || row.GetProperty("reasonCode").GetString() != "unsupported" || row.TryGetProperty("evidence", out _)))
            throw new ProbeFailure("self_test_facts");
        Console.WriteLine("{\"performed\":false,\"selfTestsPassed\":true,\"checks\":8,\"networkUsed\":false}");
    }
}
