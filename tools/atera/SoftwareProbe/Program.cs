using System.Text.Json;
using System.Reflection;
using System.Security.Cryptography;
using Sikkerheit.Host.Assessment;

// Private stdin/stdout protocol. No filesystem, HTTP, registry, user profile or policy access.
try
{
    using var input = Console.OpenStandardInput();
    using var bytes = new MemoryStream();
    var buffer = new byte[65536];
    int read;
    while ((read = input.Read(buffer)) != 0)
    {
        if (bytes.Length + read > 10 * 1024 * 1024) throw new InvalidDataException();
        bytes.Write(buffer, 0, read);
    }
    using var document = JsonDocument.Parse(bytes.ToArray());
    var root = document.RootElement;
    if (root.GetProperty("products").GetArrayLength() > 10000 || root.GetProperty("catalog").GetArrayLength() > 100)
        throw new InvalidDataException();
    var matches = SoftwareProductMatching.Analyze(root.GetProperty("products"), root.GetProperty("catalog"));
    using var source = Assembly.GetExecutingAssembly().GetManifestResourceStream("SoftwareMatcherSource")!;
    var matcherSourceSha256 = Convert.ToHexStringLower(SHA256.HashData(source));
    Console.WriteLine(JsonSerializer.Serialize(new { matcherSourceSha256, matches }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));
    return 0;
}
catch
{
    Console.Error.WriteLine("software_matching_failed");
    return 1;
}
