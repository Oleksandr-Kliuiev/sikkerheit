using System.Diagnostics;

namespace Sikkerheit.IntegrationTests.Infrastructure;

/// <summary>Real-clock samples of this process (in-process Host plus xUnit/load driver), never a VPS estimate.</summary>
internal sealed class FleetProcessMemory : IAsyncDisposable
{
    private readonly CancellationTokenSource stop=new();
    private readonly Task sampling;
    private readonly long initialWorking,initialManaged;
    private readonly int[] initialCollections=[GC.CollectionCount(0),GC.CollectionCount(1),GC.CollectionCount(2)];
    private long samples,peakWorking,peakManaged;
    internal FleetProcessMemory()
    {
        using var process=Process.GetCurrentProcess();initialWorking=process.WorkingSet64;initialManaged=GC.GetTotalMemory(false);
        peakWorking=initialWorking;peakManaged=initialManaged;sampling=SampleAsync();
    }
    private async Task SampleAsync()
    {
        using var process=Process.GetCurrentProcess();using var timer=new PeriodicTimer(TimeSpan.FromMilliseconds(100));
        try
        {
            do
            {
                process.Refresh();peakWorking=Math.Max(peakWorking,process.WorkingSet64);
                peakManaged=Math.Max(peakManaged,GC.GetTotalMemory(false));Interlocked.Increment(ref samples);
            } while(await timer.WaitForNextTickAsync(stop.Token));
        }
        catch(OperationCanceledException) when(stop.IsCancellationRequested) { }
    }
    internal object Snapshot()=>new { scope="in-process Host plus xUnit and load driver; excludes Docker PostgreSQL RSS",
        samplingIntervalMs=100,samples=Interlocked.Read(ref samples),initialWorkingSetBytes=initialWorking,peakWorkingSetBytes=Interlocked.Read(ref peakWorking),
        initialManagedBytes=initialManaged,peakManagedBytes=Interlocked.Read(ref peakManaged),currentManagedBytes=GC.GetTotalMemory(false),
        gcCollections=initialCollections.Select((initial,i)=>GC.CollectionCount(i)-initial).ToArray() };
    public async ValueTask DisposeAsync() { await stop.CancelAsync();await sampling;stop.Dispose(); }
}
