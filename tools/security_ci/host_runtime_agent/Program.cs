using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sikkerheit.HostRuntimeAgent;

internal static class Entry
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            if(args is ["--self-test"]) { SelfTest.Run();return 0; }
            if(args.Length!=0) throw new ProbeFailure("stdin_json_only");
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(90));var ct=timeout.Token;
            var buffer=new byte[65537];using var stdin=Console.OpenStandardInput();var length=0;int read;
            while((read=await stdin.ReadAsync(buffer.AsMemory(length),ct))!=0)
            { length+=read;if(length>65536) throw new ProbeFailure("input_too_large"); }
            var input=Input.Parse(buffer.AsMemory(0,length));CryptographicOperations.ZeroMemory(buffer);
            using var client=new Client(input);using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var installation=Guid.NewGuid();var fingerprint=Protocol.Fingerprint(installation);
            var challenge=await client.PostAsync("enroll_challenge","/api/v1/agent/challenges",new { purpose="enroll" },201,ct);
            var enrolled=await client.PostAsync("enrollment","/api/v1/agent/enrollments",
                Protocol.Enrollment(key,challenge.GetProperty("nonce").GetString()!,installation,fingerprint),201,ct,"Enrollment "+input.EnrollmentKey);
            var device=enrolled.GetProperty("deviceId").GetGuid();
            challenge=await client.PostAsync("session_challenge","/api/v1/agent/challenges",new { purpose="session",deviceId=device },201,ct);
            var nonce=challenge.GetProperty("nonce").GetString()!;
            var session=await client.PostAsync("session","/api/v1/agent/sessions",new { deviceId=device,nonce,
                signature=Protocol.Sign(key,string.Join('\n',"sikkerheit-session-v1",nonce,device.ToString("D"))) },201,ct);
            var authorization="Bearer "+session.GetProperty("accessToken").GetString();
            var configuration=await client.PostAsync("check_in","/api/v1/agent/check-ins",Protocol.CheckIn(fingerprint,DateTimeOffset.UtcNow),200,ct,authorization);
            var active=configuration.GetProperty("activeCheckIds").EnumerateArray().Select(v=>v.GetString()!).ToArray();
            if(!active.Contains("WIN-011",StringComparer.Ordinal) || active.Any(id=>!Protocol.Supported.Contains(id,StringComparer.Ordinal))
                || active.Distinct(StringComparer.Ordinal).Count()!=active.Length) throw new ProbeFailure("unsupported_active_configuration");
            var scan=Guid.NewGuid();var sequence=configuration.GetProperty("lastAcceptedSequence").GetInt64()+1;
            var policy=configuration.GetProperty("policyVersion").GetInt32();var now=DateTimeOffset.UtcNow;
            var bytes=Protocol.Batch(scan,sequence,policy,fingerprint,active,now);var sentAt=Protocol.Time(now);
            var receipt=await client.PostBytesAsync("scan","/api/v1/agent/scans",bytes,200,ct,authorization,scan,sentAt);
            Require(receipt,scan,sequence,false);
            var duplicate=await client.PostBytesAsync("duplicate","/api/v1/agent/scans",bytes,200,ct,authorization,scan,sentAt);
            Require(duplicate,scan,sequence,true);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                performed=true,syntheticAgent=true,nativeWindowsCollector=false,protocol="signed-enrollment-session-and-session-bound-scan-v1",
                organizationId=input.OrganizationId,deviceId=device,scanId=scan,sequence,policyVersion=policy,
                sourceAgentVersion=Protocol.Version,checkIns=1,scanPosts=2,acceptedBatches=1,duplicateRetries=1,
                declaredSupportedCheckCount=Protocol.Supported.Length,observations=active.Length,
                collectedCheckIds=active.Where(id=>id is "WIN-011" or "WIN-025"),unavailableCheckIds=active.Where(id=>id is not ("WIN-011" or "WIN-025")),
                batchSha256=Protocol.Hash(bytes),client.CertificateSha256,clockInconsistent=receipt.GetProperty("clockInconsistent").GetBoolean(),
                acceptedAt=receipt.GetProperty("acceptedAt").GetString(),fullBatchCoverage="all returned active Windows IDs are represented; unavailable does not mean pass",
                organizationBindingRequiresIndependentDatabaseAssertion=true,
            },Protocol.Json));return 0;
        }
        catch(Exception error)
        {
            // No response body, URL, certificate path, key, token or exception message is reproduced.
            Console.Error.WriteLine(error is ProbeFailure known ? "host_runtime_agent_failed:"+known.Message : "host_runtime_agent_failed");return 1;
        }
    }
    private static void Require(JsonElement receipt,Guid scan,long sequence,bool duplicate)
    {
        if(receipt.GetProperty("scanId").GetGuid()!=scan || receipt.GetProperty("sequence").GetInt64()!=sequence
            || receipt.GetProperty("duplicate").GetBoolean()!=duplicate || receipt.GetProperty("clockInconsistent").GetBoolean())
            throw new ProbeFailure("scan_receipt_binding_failed");
    }
}
