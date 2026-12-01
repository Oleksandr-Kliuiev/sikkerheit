using System.Buffers.Binary;
using System.Text;

namespace Sikkerheit.Host.ExternalChecks;

public sealed record ExternalDnsQuestion
{
    private static readonly IReadOnlyDictionary<string, ushort> Types = new Dictionary<string, ushort>(StringComparer.Ordinal)
    { ["A"] = 1, ["AAAA"] = 28, ["MX"] = 15, ["NS"] = 2, ["SOA"] = 6, ["TXT"] = 16, ["SPF"] = 99, ["CNAME"] = 5 };
    public string Name { get; }
    public string Type { get; }
    private ExternalDnsQuestion(string name, string type) { Name = name; Type = type; }

    public static ExternalDnsQuestion Create(string name, string type)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 253 || !Types.ContainsKey(type)) throw Invalid();
        var labels = name.Split('.');
        for (var i = 0; i < labels.Length; i++)
        {
            var label = labels[i];
            if (label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-'
                || label == "*" && i != 0 || label != "*" && label.Any(c => c is not (>= 'a' and <= 'z')
                    and not (>= '0' and <= '9') and not '_' and not '-')) throw Invalid();
        }
        return new(name, type);
    }

    internal byte[] Query()
    {
        using var buffer = new MemoryStream();
        Span<byte> header = stackalloc byte[12]; header.Clear();
        // RFC 8484: the HTTP exchange supplies correlation; a zero ID also permits resolver caching.
        BinaryPrimitives.WriteUInt16BigEndian(header[2..], 0x0100); // RD, one question, no DNSSEC claim.
        BinaryPrimitives.WriteUInt16BigEndian(header[4..], 1);
        buffer.Write(header);
        foreach (var label in Name.Split('.'))
        {
            buffer.WriteByte((byte)label.Length); buffer.Write(Encoding.ASCII.GetBytes(label));
        }
        buffer.WriteByte(0);
        Span<byte> tail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(tail, Types[Type]); BinaryPrimitives.WriteUInt16BigEndian(tail[2..], 1);
        buffer.Write(tail); return buffer.ToArray();
    }

    internal void RequireResponse(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response)
    {
        if (response.Length is < 17 or > 65535 || response[0] != query[0] || response[1] != query[1]
            || (BinaryPrimitives.ReadUInt16BigEndian(response[2..]) & 0xfa00) != 0x8000
            || BinaryPrimitives.ReadUInt16BigEndian(response[4..]) != 1) throw Invalid();
        var offset = 12; var labels = new List<string>();
        while (true)
        {
            if (offset >= response.Length) throw Invalid();
            var length = response[offset++];
            if (length == 0) break;
            // The first question has no earlier domain name to compress. Do not interpret pointers into headers.
            if (length > 63 || offset + length > response.Length || labels.Count >= 127) throw Invalid();
            var label = response.Slice(offset, length);
            if (label.ContainsAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-*"u8)) throw Invalid();
            labels.Add(Encoding.ASCII.GetString(label).ToLowerInvariant()); offset += length;
        }
        if (string.Join('.', labels) != Name || offset + 4 > response.Length
            || BinaryPrimitives.ReadUInt16BigEndian(response[offset..]) != Types[Type]
            || BinaryPrimitives.ReadUInt16BigEndian(response[(offset + 2)..]) != 1) throw Invalid();
    }

    private static ExternalValidationException Invalid() => new("invalid_dns_question_or_response");
}
