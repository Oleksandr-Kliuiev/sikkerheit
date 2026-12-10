using Azure.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Npgsql;
using Sikkerheit.Contracts;
using Sikkerheit.Host.Access;
using Sikkerheit.Host.Agents;
using Sikkerheit.Host.Assessment;
using Sikkerheit.Host.Data;
using Sikkerheit.Host.ExternalChecks;
using Sikkerheit.Host.Jobs;
using Sikkerheit.Host.M365;
using Sikkerheit.Host.Operations;
using Sikkerheit.Host.Organizations;
using Sikkerheit.Host.Platform;
using Sikkerheit.Host.Reports;

// Maintenance commands run with the configuration of the service but without its web server and jobs (RB-05).
if (args is ["vps-init", _])
{
    Environment.ExitCode = VpsInitCommand.Run(args);
    return;
}
var maintenance = RestoreReplayCommand.Matches(args);
var migrateOnly = args is ["migrate"];
var configurationCheck = args is ["check-configuration"];
var builder = WebApplication.CreateBuilder(maintenance || configurationCheck || migrateOnly ? [] : args);
var configuration = builder.Configuration;
var environment = builder.Environment;
if (configuration["Hosting:Profile"] == "Vps" || configuration["SIKKERHEIT_VPS_CONFIG"] is not null)
{
    var path = configuration["SIKKERHEIT_VPS_CONFIG"] ?? "/etc/sikkerheit/appsettings.vps.json";
    configuration.AddJsonFile(path, optional: false, reloadOnChange: false).AddEnvironmentVariables();
}
configuration.AddInMemoryCollection(new Dictionary<string, string?> { ["Maintenance:Enabled"] = (migrateOnly || maintenance) ? "true" : "false" });
try
{
    PrivateMaterial.LoadConfiguration(configuration);
    ProductionConfiguration.Validate(configuration, environment);
}
catch (Exception error) when (error is InvalidOperationException or System.Security.Cryptography.CryptographicException
                             or IOException or UnauthorizedAccessException)
{
    // A rejected deployment is an ordinary startup failure, not a process crash/core dump containing key material.
    Console.Error.WriteLine("Configuration rejected: " + error.Message);
    Environment.ExitCode = 1;
    return;
}
if (VpsHosting.Enabled(configuration))
{
    builder.Services.Configure<ForwardedHeadersOptions>(options =>
    {
        options.ForwardedHeaders = Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedFor
            | Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedProto;
        options.ForwardLimit = 1;
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
        foreach (var proxy in configuration.GetSection("Hosting:KnownProxies").Get<string[]>() ?? [])
            options.KnownProxies.Add(System.Net.IPAddress.Parse(proxy));
    });
}
if (maintenance)
{
    // The JSON report goes to stdout; every log line goes to stderr.
    builder.Logging.ClearProviders();
    builder.Logging.AddConsole(options => options.LogToStandardErrorThreshold = LogLevel.Trace);
}

var developmentLogin = configuration.GetValue("Auth:DevelopmentLogin", false);
if (developmentLogin && !(environment.IsDevelopment() || environment.IsEnvironment("Testing")))
{
    throw new InvalidOperationException("Auth:DevelopmentLogin is allowed only in Development or Testing");
}
var appConnection = configuration.GetConnectionString("Sikkerheit")
    ?? throw new InvalidOperationException("ConnectionStrings:Sikkerheit is required");
var entraDatabase = configuration.GetValue("Database:EntraAuth", false);

builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 1024 * 1024);
builder.Services.ConfigureHttpJsonOptions(options => ApiJson.Configure(options.SerializerOptions));
builder.Services.AddSingleton(TimeProvider.System);
Telemetry.Add(builder.Services, configuration);
builder.Services.AddSingleton(_ =>
    DatabaseConnections.Create(appConnection, entraDatabase, configuration["Database:ManagedIdentityClientId"]));
builder.Services.AddSingleton<DbScopes>();
builder.Services.AddSingleton<SchemaMigrator>();
builder.Services.AddSingleton<ContractSchemas>();
builder.Services.AddSingleton<RequestBodies>();
builder.Services.AddSingleton<Sikkerheit.Host.ExternalChecks.ExternalRequestLimits>();
builder.Services.AddSingleton<PolicyRules>();
builder.Services.AddSingleton<StandardPolicy>();
builder.Services.AddSingleton<StaffSessions>();
var entra = configuration.GetSection("Auth:Entra").Get<EntraOptions>() ?? new EntraOptions();
builder.Services.AddSingleton(entra);
builder.Services.AddSingleton<IStaffIdentityProvider>(sp => entra.Configured
    ? new EntraStaffIdentityProvider(entra, sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<EntraStaffIdentityProvider>>())
    : new UnconfiguredStaffIdentityProvider());
ConfigureDataProtection(builder.Services, configuration, environment);
builder.Services.AddSingleton(_ => new Cursors(ProductionConfiguration.HmacKey(configuration, environment, "Cursors:Key")));
builder.Services.AddHttpClient("S3SecurityLog", client => client.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) });
builder.Services.AddSingleton<ISecurityLog>(sp => VpsHosting.Enabled(configuration)
    ? new S3SecurityLog(configuration.GetSection("SecurityLog:S3").Get<S3LogOptions>()!,
        sp.GetRequiredService<IHttpClientFactory>().CreateClient("S3SecurityLog"), sp.GetRequiredService<TimeProvider>())
    : SecurityLog(configuration, environment));
builder.Services.AddSingleton(FileStore(configuration, environment));
var m365 = configuration.GetSection("M365").Get<M365Options>() ?? new M365Options();
builder.Services.AddSingleton(m365);
builder.Services.AddSingleton(new GraphRetryPolicy());
builder.Services.AddSingleton<IGraphRateStore, PostgresGraphRateStore>();
builder.Services.AddSingleton<GraphLimiter>();
builder.Services.AddSingleton(new CollectorOptions
{
    PerUserMfa = m365.PerUserMfa,
    WhatIfPrivilegedUsers = Math.Clamp(m365.WhatIfPrivilegedUsers, 0, 100),
});
builder.Services.AddHttpClient<GraphClient>().ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false,
    // Handlers are retained by JobRunner. Refresh connections so Graph DNS changes are still observed.
    PooledConnectionLifetime = TimeSpan.FromMinutes(5),
});
builder.Services.AddHttpClient<ITenantResolver, OpenIdTenantResolver>();
builder.Services.AddSingleton<IGraphTokenProvider>(sp => VpsHosting.Enabled(configuration)
    ? VpsHosting.GraphTokens(m365, sp.GetRequiredService<TimeProvider>())
    : string.IsNullOrEmpty(m365.ClientId) || string.IsNullOrEmpty(m365.KeyVaultUri)
    ? new UnconfiguredGraphTokenProvider()
    : new KeyVaultGraphTokenProvider(m365, sp.GetRequiredService<TimeProvider>()));
builder.Services.AddTransient<M365Collector>();
builder.Services.AddSingleton(sp => DefenderTokens.Create(m365, sp.GetRequiredService<TimeProvider>()));
builder.Services.AddHttpClient<DefenderEndpointClient>(client => client.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) });
builder.Services.AddTransient<CloudExtensionCollector>();
builder.Services.AddTransient<ApplicationGovernanceCollector>();
var assuranceOptions = AssuranceOptions.Read(configuration.GetSection("Assurance"));
builder.Services.AddSingleton(assuranceOptions);
var ateraTickets = configuration.GetSection("AteraTickets").Get<AteraTicketOptions>() ?? new AteraTicketOptions();
var ateraInventory = configuration.GetSection("AteraInventory").Get<AteraInventoryOptions>() ?? new AteraInventoryOptions();
ateraInventory.Validate();
builder.Services.AddSingleton(ateraInventory);
builder.Services.AddHttpClient<AteraInventoryClient>(client => client.Timeout = TimeSpan.FromSeconds(15))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false });
if (ateraInventory.Enabled) builder.Services.AddHostedService<AteraInventoryWorker>();
var installInvitations = configuration.GetSection("InstallInvitations").Get<Sikkerheit.Host.Installation.InstallInvitationOptions>()
    ?? new Sikkerheit.Host.Installation.InstallInvitationOptions();
builder.Services.AddSingleton(installInvitations);
builder.Services.AddSingleton<Sikkerheit.Host.Installation.InstallCampaigns>();
builder.Services.AddSingleton<Sikkerheit.Host.Installation.InstallCheckStatus>();
builder.Services.AddSingleton<Sikkerheit.Host.Installation.InstallCodeLimits>();
// Install invitations read Atera with the inventory's own key; without a key the links still work and binding is manual.
if (!string.IsNullOrWhiteSpace(ateraInventory.ApiKeyFile))
    builder.Services.AddHostedService<Sikkerheit.Host.Installation.InstallInvitationWorker>();
builder.Services.AddHttpClient(nameof(BrowserVersionCatalog), client => client.Timeout = TimeSpan.FromSeconds(15))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false });
builder.Services.AddSingleton<BrowserVersionCatalog>();
if (BrowserVersionRefresh.ShouldRun(configuration, ateraInventory.Enabled)) builder.Services.AddHostedService<BrowserVersionRefresh>();
builder.Services.AddSingleton(ateraTickets);
builder.Services.AddHttpClient<AteraTicketClient>(client => client.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) });
builder.Services.AddTransient<IJobHandler, M365CollectionJob>();
var externalManaged=configuration.GetSection("ExternalChecks:Managed").Get<ExternalManagedOptions>() ?? new ExternalManagedOptions();
builder.Services.AddSingleton(externalManaged);
builder.Services.AddSingleton(externalManaged.Registry(environment));
builder.Services.AddSingleton<ExternalScheduleDispatcher>();
builder.Services.AddSingleton<IExternalDnsSessionFactory,ExternalDnsSessionFactory>();
builder.Services.AddSingleton<IExternalTransportSessionFactory,ExternalTransportSessionFactory>();
builder.Services.AddSingleton<IExternalTransportResolver,ExternalTransportResolver>();
builder.Services.AddSingleton<IExternalTransportBrokerFactory,ExternalTransportBrokerFactory>();
builder.Services.AddSingleton<IExternalPublicHttps,ExternalPublicHttps>();
builder.Services.AddSingleton<IExternalDnsNetwork,ExternalDnsNetwork>();
builder.Services.AddTransient<IJobHandler,ExternalDnsJob>();
builder.Services.AddTransient<IJobHandler, Sikkerheit.Host.Assessment.FreshnessSweepJob>();
builder.Services.AddTransient<IJobHandler, Sikkerheit.Host.Assessment.ReviewExpiryJob>();
builder.Services.AddTransient<IJobHandler, Sikkerheit.Host.Assessment.RecalculatePolicyJob>();
builder.Services.AddSingleton(new AgentOptions
{
    NonceKey = ProductionConfiguration.HmacKey(configuration, environment, "Agents:NonceKey"),
    MinimumAgentVersion = configuration["Agents:MinimumAgentVersion"] ?? "0.1.0",
});
builder.Services.AddSingleton(sp => new Nonces(sp.GetRequiredService<AgentOptions>().NonceKey, sp.GetRequiredService<TimeProvider>()));
builder.Services.AddSingleton<AgentLimits>();
builder.Services.AddHttpClient(ReleaseImportJob.HttpClientName, client =>
{
    client.BaseAddress = new Uri("https://" + ReleaseImportJob.Host);
    client.Timeout = TimeSpan.FromSeconds(60);
});
builder.Services.AddTransient<IJobHandler, PatchLevelSweepJob>();
builder.Services.AddTransient<IJobHandler, ScanRequestExpiryJob>();
builder.Services.AddTransient<IJobHandler, AgentHealthJob>();
builder.Services.AddTransient<IJobHandler, ReleaseImportJob>();
builder.Services.AddHttpClient(MailDomainResolver.HttpClientName, client =>
{
    client.BaseAddress = new Uri("https://" + MailDomainResolver.Host);
    client.Timeout = TimeSpan.FromSeconds(20);
});
builder.Services.AddTransient<IJobHandler, MailDomainCheckJob>();
builder.Services.AddTransient<IJobHandler, AteraCoverageJob>();
builder.Services.AddTransient<IJobHandler, ReleaseCatalogCheckJob>();
builder.Services.AddTransient<ReportService>();
builder.Services.AddTransient<IJobHandler>(sp => sp.GetRequiredService<ReportService>());
builder.Services.AddTransient<IJobHandler, WeeklyReportJob>();
builder.Services.AddTransient<IJobHandler, MonthlyReportJob>();
builder.Services.AddTransient<IJobHandler, Sikkerheit.Host.Exports.OrganizationExportJob>();
builder.Services.AddTransient<IJobHandler, OrganizationDeleteJob>();
builder.Services.AddTransient<IJobHandler, RetentionPurgeJob>();
var jobOptions = configuration.GetSection("Jobs").Get<JobExecutionOptions>() ?? new JobExecutionOptions();
jobOptions.Validate();
externalManaged.ValidateConcurrency(jobOptions);
builder.Services.AddSingleton(jobOptions);
builder.Services.AddSingleton<JobRunner>();
builder.Services.AddSingleton<RestoreReplay>();
builder.Services.AddSingleton<Scheduler>();
if (configuration.GetValue("Jobs:Enabled", false))
{
    if (ateraTickets.Enabled) builder.Services.AddHostedService<AteraTicketWorker>();
    if (assuranceOptions.Enabled) builder.Services.AddHostedService<OrganizationAssuranceWorker>();
    if (VpsHosting.Enabled(configuration)) builder.Services.AddHostedService<LocalFileRetention>();
    // Only the production slot runs jobs (02 «Развёртывание и окружения»). Development may run queued jobs
    // (reports, exports) without the scheduler.
    builder.Services.AddHostedService(sp => sp.GetRequiredService<JobRunner>());
    builder.Services.AddHostedService<JobMonitor>();
    if (configuration.GetValue("Jobs:SchedulerEnabled", true))
    {
        builder.Services.AddHostedService(sp => sp.GetRequiredService<Scheduler>());
    }
}
builder.Services.AddAuthentication(SessionAuthenticationHandler.SchemeName)
    .AddScheme<AuthenticationSchemeOptions, SessionAuthenticationHandler>(SessionAuthenticationHandler.SchemeName, null);
builder.Services.AddAuthorization();

var app = builder.Build();

if (configurationCheck)
{
    Console.WriteLine("Configuration is valid; database, storage access and tenant consent are not checked.");
    await app.DisposeAsync();
    return;
}

if (maintenance)
{
    Environment.ExitCode = await RestoreReplayCommand.RunAsync(app.Services, args[1..], Console.Out, Console.Error,
        CancellationToken.None);
    await app.DisposeAsync();
    return;
}

if (migrateOnly || configuration.GetValue("Database:MigrateOnStart", false))
{
    var owner = configuration.GetConnectionString("SikkerheitOwner")
        ?? throw new InvalidOperationException("ConnectionStrings:SikkerheitOwner is required to migrate");
    await using var ownerSource = DatabaseConnections.Create(owner, entraDatabase, configuration["Database:OwnerIdentityClientId"]);
    var principals = configuration.GetSection("Database:AppPrincipals").Get<DatabasePrincipal[]>() ?? [];
    await app.Services.GetRequiredService<SchemaMigrator>()
        .MigrateAsync(ownerSource, configuration["Database:AppRole"] ?? "sikkerheit_app", principals, CancellationToken.None);
}
if (migrateOnly)
{
    await app.DisposeAsync();
    return;
}
if (VpsHosting.Enabled(configuration))
{
    try { await VpsReadiness.CheckAsync(app.Services, CancellationToken.None); }
    catch (Exception error) when (error is not OperationCanceledException)
    {
        Console.Error.WriteLine("VPS dependency checks failed: " + error.GetType().Name);
        Environment.ExitCode = 1;
        await app.DisposeAsync();
        return;
    }
}

if (VpsHosting.Enabled(configuration)) app.UseForwardedHeaders();
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<ProblemMiddleware>();
app.UseMiddleware<HostRoutingMiddleware>();
if (!environment.IsDevelopment() && !environment.IsEnvironment("Testing"))
{
    app.UseHsts();
}
PortalFiles.Use(app);
app.UseAuthentication();
app.UseMiddleware<CsrfMiddleware>();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
if (VpsHosting.Enabled(configuration))
{
    app.MapGet("/ready", async (CancellationToken ct) =>
    {
        try
        {
            await VpsReadiness.CheckAsync(app.Services, ct);
            return Results.Ok(new { status = "ready" });
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    });
}
AccessEndpoints.Map(app, developmentLogin);
if (entra.Configured)
{
    LoginEndpoints.Map(app);
}
else if (environment.IsProduction())
{
    throw new InvalidOperationException("Auth:Entra (TenantId, ClientId, RedirectUri) is required in Production");
}
OrganizationEndpoints.Map(app);
AnalysisEndpoints.Map(app);
PolicyTemplateEndpoints.Map(app);
PolicyTemplateApplications.Map(app);
ConnectionEndpoints.Map(app);
AgentEndpoints.Map(app);
BackupUploads.Map(app);
DirectoryUploads.Map(app);
Revisions.Map(app);
ReleaseCatalog.Map(app);
PatchQualificationEndpoints.Map(app);
Sikkerheit.Host.ExternalChecks.ExternalEndpoints.Map(app);
Sikkerheit.Host.Assessment.FindingEndpoints.Map(app);
ReportEndpoints.Map(app);
ReportTemplates.Map(app);
PortfolioEndpoints.Map(app);
Sikkerheit.Host.Exports.OrganizationExports.Map(app);
Sikkerheit.Host.Installation.InstallInvitationEndpoints.Map(app);
Sikkerheit.Host.Installation.InvitePublic.Map(app);
app.MapFallback("/api/{**path}", (HttpContext http) => Problems.Result(http, ProblemCodes.NotFound));
app.MapFallback("/auth/{**path}", (HttpContext http) => Problems.Result(http, ProblemCodes.NotFound));
PortalFiles.MapFallback(app);

app.Run();

// The security log: an immutable Blob container in Azure (06), files in development and tests.
static ISecurityLog SecurityLog(IConfiguration configuration, IHostEnvironment environment)
{
    var container = configuration["SecurityLog:ContainerUri"];
    if (!string.IsNullOrEmpty(container))
    {
        return new BlobSecurityLog(new Uri(container), new DefaultAzureCredential());
    }
    if (environment.IsProduction())
    {
        throw new InvalidOperationException("SecurityLog:ContainerUri is required in Production");
    }
    return new FileSecurityLog(configuration["SecurityLog:Directory"] ?? Path.Combine(Path.GetTempPath(), "sikkerheit-security-log"));
}

// Keys protecting the staff token caches: a private Blob with keys wrapped by Key Vault in Azure (06).
static void ConfigureDataProtection(IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
{
    if (VpsHosting.Enabled(configuration))
    {
        VpsHosting.ConfigureDataProtection(services, configuration);
        return;
    }
    var dataProtection = services.AddDataProtection().SetApplicationName("Sikkerheit");
    var blob = configuration["DataProtection:BlobUri"];
    var key = configuration["DataProtection:KeyVaultKeyId"];
    if (!string.IsNullOrEmpty(blob) && !string.IsNullOrEmpty(key))
    {
        var credential = new DefaultAzureCredential();
        dataProtection.PersistKeysToAzureBlobStorage(new Uri(blob), credential).ProtectKeysWithAzureKeyVault(new Uri(key), credential);
    }
    else if (environment.IsProduction())
    {
        throw new InvalidOperationException("DataProtection:BlobUri and DataProtection:KeyVaultKeyId are required in Production");
    }
}

// Reports and exports: private Blob containers by managed identity in Azure, a local directory in development.
static IFileStore FileStore(IConfiguration configuration, IHostEnvironment environment)
{
    if (VpsHosting.Enabled(configuration)) return new LocalFileStore(configuration["Storage:LocalDirectory"]!);
    var account = configuration["Storage:BlobServiceUri"];
    if (!string.IsNullOrEmpty(account))
    {
        return new BlobFileStore(new Uri(account), new DefaultAzureCredential());
    }
    if (environment.IsProduction() && !VpsHosting.Enabled(configuration))
    {
        throw new InvalidOperationException("Storage:BlobServiceUri is required in Production");
    }
    return new LocalFileStore(configuration["Storage:LocalDirectory"] ?? Path.Combine(Path.GetTempPath(), "sikkerheit-files"));
}

public partial class Program;
