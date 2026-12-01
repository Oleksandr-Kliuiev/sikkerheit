using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Sikkerheit.HostRuntimeAgent;

internal sealed class ProbeFailure(string code) : Exception(code);
internal sealed record Input(Uri BaseUrl,Guid OrganizationId,string EnrollmentKey,string CaCertificate)
{
    internal static Input Parse(ReadOnlyMemory<byte> bytes)
    {
        using var json=JsonDocument.Parse(bytes,new JsonDocumentOptions { MaxDepth=4 });var value=json.RootElement;
        if(value.ValueKind!=JsonValueKind.Object || !value.EnumerateObject().Select(p=>p.Name).Order(StringComparer.Ordinal)
                .SequenceEqual(new[] { "baseUrl","caCertificate","enrollmentKey","organizationId" })) throw new ProbeFailure("invalid_input_shape");
        var url=new Uri(value.GetProperty("baseUrl").GetString()!,UriKind.Absolute);
        if(url.Scheme!="https" || !IPAddress.TryParse(url.Host.Trim('[',']'),out var address) || !IPAddress.IsLoopback(address)
            || url.AbsolutePath!="/" || url.Query.Length!=0 || url.Fragment.Length!=0 || url.UserInfo.Length!=0)
            throw new ProbeFailure("owned_numeric_loopback_https_required");
        var org=value.GetProperty("organizationId").GetGuid();var key=value.GetProperty("enrollmentKey").GetString()!;
        var cert=value.GetProperty("caCertificate").GetString()!;
        if(org==Guid.Empty || key.Length is <16 or >512 || key.Any(char.IsWhiteSpace) || !Path.IsPathFullyQualified(cert))
            throw new ProbeFailure("invalid_input_values");
        return new(url,org,key,cert);
    }
}

internal sealed class Client : IDisposable
{
    private readonly HttpClient http;
    internal string CertificateSha256 { get; }
    internal Client(Input input)
    {
        var bytes=File.ReadAllBytes(input.CaCertificate);
        using var certificate=X509CertificateLoader.LoadCertificate(bytes);
        var pin=SHA256.HashData(certificate.RawData);CertificateSha256=Convert.ToHexStringLower(pin);
        var handler=new SocketsHttpHandler { AllowAutoRedirect=false,UseCookies=false,UseProxy=false,
            SslOptions=new SslClientAuthenticationOptions { EnabledSslProtocols=SslProtocols.Tls12|SslProtocols.Tls13,
                RemoteCertificateValidationCallback=(_,peer,_,errors)=>peer is not null
                    && (errors&~SslPolicyErrors.RemoteCertificateChainErrors)==SslPolicyErrors.None
                    && CryptographicOperations.FixedTimeEquals(SHA256.HashData(peer.GetRawCertData()),pin) } };
        http=new(handler) { BaseAddress=input.BaseUrl,Timeout=TimeSpan.FromSeconds(20) };
    }
    internal Task<JsonElement> PostAsync(string step,string path,object body,int expected,CancellationToken ct,string? authorization=null)=>
        PostBytesAsync(step,path,JsonSerializer.SerializeToUtf8Bytes(body,Protocol.Json),expected,ct,authorization);

    internal async Task<JsonElement> PostBytesAsync(string step,string path,byte[] body,int expected,CancellationToken ct,
        string? authorization=null,Guid? scan=null,string? sentAt=null)
    {
        using var request=new HttpRequestMessage(HttpMethod.Post,path) { Content=new ByteArrayContent(body) };
        request.Content.Headers.ContentType=new MediaTypeHeaderValue("application/json");
        if(authorization is not null) request.Headers.TryAddWithoutValidation("Authorization",authorization);
        if(scan is not null)
        {
            request.Headers.Add("Idempotency-Key",scan.Value.ToString("D"));request.Headers.Add("Sikkerheit-Sent-At",sentAt!);
        }
        using var response=await http.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,ct);
        if((int)response.StatusCode!=expected) throw new ProbeFailure($"http_{step}_{(int)response.StatusCode}");
        using var stream=await response.Content.ReadAsStreamAsync(ct);using var memory=new MemoryStream();var buffer=new byte[4096];
        int read;while((read=await stream.ReadAsync(buffer,ct))!=0)
        { if(memory.Length+read>65536) throw new ProbeFailure("oversized_response");await memory.WriteAsync(buffer.AsMemory(0,read),ct); }
        using var parsed=JsonDocument.Parse(memory.ToArray(),new JsonDocumentOptions { MaxDepth=12 });return parsed.RootElement.Clone();
    }
    public void Dispose()=>http.Dispose();
}
