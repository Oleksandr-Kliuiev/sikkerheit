using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Sikkerheit.HostRuntimeAgent;

internal static class Protocol
{
    internal const string Version="0.3.13";
    internal const string DisplayName="SYNTHETIC-HOST-RUNTIME-AGENT";
    internal static readonly string[] Supported=Enumerable.Range(1,25).Select(i=>$"WIN-{i:000}").ToArray();
    internal static readonly JsonSerializerOptions Json=new(JsonSerializerDefaults.Web);
    internal static string Time(DateTimeOffset value)=>value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'",CultureInfo.InvariantCulture);
    internal static string B64(byte[] bytes)=>Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
    internal static string Hash(byte[] bytes)=>Convert.ToHexStringLower(SHA256.HashData(bytes));
    internal static string Sign(ECDsa key,string value)=>B64(key.SignData(Encoding.UTF8.GetBytes(value),HashAlgorithmName.SHA256,
        DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    internal static string Fingerprint(Guid installation)=>Convert.ToHexStringLower(HMACSHA256.HashData(installation.ToByteArray(bigEndian:true),
        Encoding.UTF8.GetBytes(Guid.NewGuid().ToString("D")+"\0"+Guid.NewGuid().ToString("D"))));

    internal static object Enrollment(ECDsa key,string nonce,Guid installation,string fingerprint)
    {
        var point=key.ExportParameters(false).Q;var x=B64(point.X!);var y=B64(point.Y!);var request=Guid.NewGuid();
        var thumb=B64(SHA256.HashData(Encoding.UTF8.GetBytes($$"""{"crv":"P-256","kty":"EC","x":"{{x}}","y":"{{y}}"}""")));
        var signed=string.Join('\n',"sikkerheit-enroll-v1",nonce,request.ToString("D"),installation.ToString("D"),fingerprint,"software",thumb);
        return new { registrationRequestId=request,installationId=installation,displayName=DisplayName,machineFingerprint=fingerprint,
            publicKey=new { kty="EC",crv="P-256",x,y },keyProtection="software",nonce,signature=Sign(key,signed) };
    }

    internal static object CheckIn(string fingerprint,DateTimeOffset now)=>new
    {
        observedAt=Time(now),agentVersion=Version,configSchemaVersion=2,supportedCheckIds=Supported,
        machineFingerprint=fingerprint,reportedDisplayName=DisplayName,queueDepth=0,bufferBytes=0,droppedBatchCount=0,rejectedBatchCount=0,
        configRejected=false,serviceStarts=1,lastCrashAt=(string?)null,workingSetMb=0,cpuSeconds=0,abandonedCollectors=0,
    };

    internal static byte[] Batch(Guid scan,long sequence,int policy,string fingerprint,IReadOnlyList<string> active,DateTimeOffset now)
    {
        var observations=new JsonArray();
        foreach(var id in active)
        {
            var row=new JsonObject
            {
                ["checkId"]=id,["collectorVersion"]=Version,["observedAt"]=Time(now.AddSeconds(-2)),
                ["subject"]=id is "WIN-001" or "WIN-002"
                    ? JsonSerializer.SerializeToNode(new { type="volume",volumeId=@"\\?\Volume{5f1c2c1e-8a8f-4b3e-9a51-3c1d2e4f6a7b}\",mountPoint="C:",role="os" },Json)
                    : JsonSerializer.SerializeToNode(new { type="device" },Json),
            };
            if(id is "WIN-011" or "WIN-025")
            {
                row["collectionStatus"]="collected";
                row["evidence"]=id=="WIN-011"
                    ? JsonSerializer.SerializeToNode(new { editionId="Professional",displayVersion="25H2",build=26200,ubr=9711,architecture="x64" },Json)
                    : JsonSerializer.SerializeToNode(new { scope="machine",lsaProtectionMode="not_configured",
                        lsaProtectionRunning=false,wdigestUseLogonCredential=false },Json);
            }
            else { row["collectionStatus"]="unavailable";row["reasonCode"]="unsupported"; }
            observations.Add(row);
        }
        return JsonSerializer.SerializeToUtf8Bytes(new JsonObject
        {
            ["schemaVersion"]="2.0",["scanId"]=scan.ToString("D"),["sequence"]=sequence,["agentVersion"]=Version,["policyVersion"]=policy,
            ["machineFingerprint"]=fingerprint,["startedAt"]=Time(now.AddSeconds(-3)),["completedAt"]=Time(now.AddSeconds(-1)),
            ["scanRequestId"]=null,["observations"]=observations,
        },Json);
    }
}
