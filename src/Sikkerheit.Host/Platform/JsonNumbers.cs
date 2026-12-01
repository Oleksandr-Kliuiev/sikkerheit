using System.Text.Json;
using Sikkerheit.Contracts;

namespace Sikkerheit.Host.Platform;

/// <summary>JSON Schema integers may use 2.0 or 2e0. Parse their numeric value without overflowing CLR counters.</summary>
public static class JsonNumbers
{
    public static long Int64(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDecimal(out var number) || number != decimal.Truncate(number)
            || number < long.MinValue || number > long.MaxValue)
            throw new ApiProblemException(ProblemCodes.SchemaViolation, "Integer outside the supported range");
        return (long)number;
    }

    public static int Int32(JsonElement value)
    {
        var number = Int64(value);
        if (number is < int.MinValue or > int.MaxValue)
            throw new ApiProblemException(ProblemCodes.SchemaViolation, "Integer outside the supported range");
        return (int)number;
    }
}
