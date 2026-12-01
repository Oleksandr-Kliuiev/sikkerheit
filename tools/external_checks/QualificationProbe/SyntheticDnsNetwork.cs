using System.Buffers.Binary;
using System.Text;
using Sikkerheit.Host.ExternalChecks;

// Synthetic DNS only; shared by isolated qualification executables, never registered in deployed Host.
internal sealed class SyntheticDnsNetwork(bool unavailable, bool permissive) : IExternalDnsNetwork
{
    public Task<ExternalDnsSnapshot> QueryAsync(ExternalDnsQuestion question, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (unavailable) return Task.FromResult(new ExternalDnsSnapshot(question.Name, question.Type, "timeout", null));
        var text = (question.Name, question.Type) switch
        {
            ("example.test", "TXT") => permissive ? "v=spf1 include:open.test -all" : "v=spf1 -all",
            ("open.test", "TXT") => "v=spf1 +all",
            ("_dmarc.example.test", "TXT") => permissive ? "v=DMARC1; p=reject; sp=reject; pct=25" : "v=DMARC1; p=reject; sp=reject",
            ("_mta-sts.example.test", "TXT") => "v=STSv1; id=1",
            ("_smtp._tls.example.test", "TXT") => "v=TLSRPTv1; rua=mailto:tls@example.test",
            _ => null,
        };
        var mx = question is { Name: "example.test", Type: "MX" };
        using var wire = new MemoryStream();
        void Number(int value) { Span<byte> bytes = stackalloc byte[2]; BinaryPrimitives.WriteUInt16BigEndian(bytes, (ushort)value); wire.Write(bytes); }
        void Name(string value) { foreach (var label in value.Split('.')) { wire.WriteByte((byte)label.Length); wire.Write(Encoding.ASCII.GetBytes(label)); } wire.WriteByte(0); }
        var type = question.Type switch { "TXT" => 16, "SPF" => 99, "MX" => 15, "NS" => 2, "SOA" => 6, "CNAME" => 5, "A" => 1, "AAAA" => 28, _ => throw new InvalidOperationException() };
        Number(0); Number(0x8180); Number(1); Number(text is not null || mx ? 1 : 0); Number(0); Number(0);
        Name(question.Name); Number(type); Number(1);
        if (text is not null || mx)
        {
            Number(0xc00c); Number(type); Number(1); Number(0); Number(60);
            if (text is not null) { var bytes = Encoding.ASCII.GetBytes(text); Number(bytes.Length + 1); wire.WriteByte((byte)bytes.Length); wire.Write(bytes); }
            else { Number(2 + "mail.example.test".Length + 2); Number(10); Name("mail.example.test"); }
        }
        return Task.FromResult(new ExternalDnsSnapshot(question.Name, question.Type, "answer", Convert.ToBase64String(wire.ToArray())));
    }
    public Task<ExternalMtaPolicySnapshot> PolicyAsync(string domain, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (domain != "example.test") throw new InvalidOperationException();
        return Task.FromResult(new ExternalMtaPolicySnapshot(unavailable ? "timeout" : "available", unavailable ? null
            : "version: STSv1\nmode: enforce\nmax_age: 86400\nmx: mail.example.test\n"));
    }
}
