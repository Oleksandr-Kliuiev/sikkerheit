// Local restore lab: an HTTPS tunnel to the exact read-only journal endpoint; no Microsoft/VPS route.
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

var listener = new TcpListener(IPAddress.Any, 3128);
listener.Start();
_ = LocalHttpRelay();
Console.WriteLine("{\"ready\":true}");
while (true)
{
    var client = await listener.AcceptTcpClientAsync();
    _ = Handle(client);
}
static async Task LocalHttpRelay()
{
    // Docker Desktop does not publish ports on an internal-only network. This bridge exposes only the restored app,
    // with the host binding separately restricted to 127.0.0.1. It grants no outbound route to the app.
    var listener = new TcpListener(IPAddress.Any, 8081); listener.Start();
    while (true)
    {
        var client = await listener.AcceptTcpClientAsync();
        _ = Relay(client);
    }
    static async Task Relay(TcpClient client)
    {
        using (client)
        using (var target = new TcpClient())
        using (var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3)))
        {
            try
            {
                await target.ConnectAsync("app", 8080, timeout.Token);
                await Task.WhenAny(client.GetStream().CopyToAsync(target.GetStream(), timeout.Token),
                    target.GetStream().CopyToAsync(client.GetStream(), timeout.Token));
            }
            catch (Exception) { /* No request, cookie, response or payload logging. */ }
        }
    }
}
static async Task Handle(TcpClient client)
{
    using (client)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5));
            var input = client.GetStream();
            var bytes = new List<byte>();
            var one = new byte[1];
            while (bytes.Count < 8192)
            {
                if (await input.ReadAsync(one, timeout.Token) == 0) return;
                bytes.Add(one[0]);
                if (bytes.Count >= 4 && Encoding.ASCII.GetString(bytes.ToArray()[^4..]) == "\r\n\r\n") break;
            }
            var first = Encoding.ASCII.GetString(bytes.ToArray()).Split("\r\n")[0].Split(' ');
            var permitted = first.Length == 3 && first[0] == "CONNECT" && first[1] == "s3.eu-north-1.amazonaws.com:443";
            Console.WriteLine(JsonSerializer.Serialize(new { allowed = permitted, destination = first.Length > 1 ? first[1] : "invalid" }));
            if (!permitted) { await input.WriteAsync("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"u8.ToArray()); return; }
            using var remote = new TcpClient();
            await remote.ConnectAsync("s3.eu-north-1.amazonaws.com", 443, timeout.Token);
            await input.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray());
            var output = remote.GetStream();
            await Task.WhenAny(input.CopyToAsync(output, timeout.Token), output.CopyToAsync(input, timeout.Token));
        }
        catch (Exception e) { Console.WriteLine(JsonSerializer.Serialize(new { connectionStopped = e.GetType().Name })); }
    }
}
