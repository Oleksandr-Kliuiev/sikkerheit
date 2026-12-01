var connection = Environment.GetEnvironmentVariable("PATCH_PROBE_DATABASE")
    ?? throw new InvalidOperationException("A disposable database connection is required");
PatchM365RecalculationProbe.ValidateEndpoint(connection);
var fullJob = Environment.GetEnvironmentVariable("PATCH_PROBE_FULL_JOB") == "true";
Console.WriteLine(await PatchM365RecalculationProbe.RunAsync(connection, DateTimeOffset.UtcNow, fullJob));
