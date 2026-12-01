using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Sikkerheit.Agent.Status;

namespace Sikkerheit.Agent.Runtime;

/// <summary>The loop of the service: one step of the engine every few seconds. The service has no listeners and no pipes (02).</summary>
public sealed class AgentWorker(AgentEngine engine, ILogger<AgentWorker> log, ILocalStatusPublisher? status = null) : BackgroundService
{
    private static readonly TimeSpan Tick = TimeSpan.FromSeconds(15);
    private bool _stepFailed;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        engine.Initialize();
        engine.LocalStatusChanged = Publish;
        Publish();
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await engine.StepAsync(stoppingToken).ConfigureAwait(false);
                    _stepFailed = false;
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    _stepFailed = true;
                    log.LogError(exception, "The step of the agent failed");
                }
                Publish();
                if (engine.ShouldExit)
                {
                    log.LogCritical("Three collectors are abandoned: the service ends with an error, SCM restarts it by the recovery actions");
                    // A process that ends without the STOPPED status of the service is a failure for SCM (recovery actions of the MSI).
                    Environment.Exit(1);
                }
                await Task.Delay(Tick, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Stop of the service.
        }
        finally
        {
            engine.Shutdown();
            status?.Publish(engine.LocalStatus(running: false));
            engine.LocalStatusChanged = null;
        }
    }

    private void Publish()
    {
        if (status is null) return;
        var snapshot = engine.LocalStatus();
        status.Publish(_stepFailed || engine.ShouldExit ? snapshot with { State = "runtimeerror" } : snapshot);
    }
}
