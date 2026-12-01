namespace Sikkerheit.Host.Jobs;

/// <summary>Separate bounded lanes keep long Graph collections from blocking reports and maintenance.</summary>
public sealed class JobExecutionOptions
{
    public int CollectionConcurrency { get; init; } = 8;
    public int MaintenanceConcurrency { get; init; } = 2;
    public int ExternalConcurrency { get; init; } = 2;

    public void Validate()
    {
        if (CollectionConcurrency is < 1 or > 8 || MaintenanceConcurrency is < 1 or > 8 || ExternalConcurrency is < 1 or > 4)
        {
            throw new InvalidOperationException("Jobs:CollectionConcurrency and Jobs:MaintenanceConcurrency must be 1–8; Jobs:ExternalConcurrency must be 1–4");
        }
    }
}
