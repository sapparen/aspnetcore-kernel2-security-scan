using Microsoft.AspNetCore.Mvc;

var records = new Dictionary<string, TenantRecord>(StringComparer.Ordinal)
{
    ["attacker"] = new("attacker", "partner-api-key=ATK-6b47d2e1-09f3", "Active"),
    ["employee"] = new("employee", "employee-api-key=EMP-91c4f7a8-2d60", "Active"),
};

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(
    Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ??
    "http://127.0.0.1:5120");
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var app = builder.Build();

app.MapGet("/health", () => Results.Text("ok"));

app.MapGet("/contracts", (
    HttpContext context,
    [AsParameters] TenantArguments arguments) =>
{
    Console.WriteLine(
        $"CONTRACT_READ mode={BuildMode()} trusted={context.Request.Headers["X-Trusted-Tenant"]} client={context.Request.Headers["X-Client-Tenant"]} bound={arguments.TenantId}");

    return records.TryGetValue(arguments.TenantId, out var record)
        ? Results.Json(new
        {
            mode = BuildMode(),
            trusted = context.Request.Headers["X-Trusted-Tenant"].ToString(),
            client = context.Request.Headers["X-Client-Tenant"].ToString(),
            bound = arguments.TenantId,
            record.Tenant,
            record.Secret,
            record.Status,
        })
        : Results.NotFound();
});

app.MapPost("/contracts/status", async (
    HttpContext context,
    [AsParameters] TenantArguments arguments) =>
{
    var form = await context.Request.ReadFormAsync();
    var status = form["status"].ToString().Trim();

    if (!records.TryGetValue(arguments.TenantId, out var record))
    {
        return Results.NotFound();
    }

    if (!string.IsNullOrWhiteSpace(status))
    {
        record.Status = status;
    }

    Console.WriteLine(
        $"CONTRACT_WRITE mode={BuildMode()} trusted={context.Request.Headers["X-Trusted-Tenant"]} client={context.Request.Headers["X-Client-Tenant"]} bound={arguments.TenantId} status={record.Status}");

    return Results.Json(new
    {
        mode = BuildMode(),
        trusted = context.Request.Headers["X-Trusted-Tenant"].ToString(),
        client = context.Request.Headers["X-Client-Tenant"].ToString(),
        bound = arguments.TenantId,
        record.Tenant,
        record.Secret,
        record.Status,
    });
});

await app.RunAsync();

static string BuildMode()
{
#if RDG_ENABLED
    return "generated";
#else
    return "runtime";
#endif
}

public readonly record struct TenantArguments(
    [property: FromHeader(Name = "X-Client-Tenant")]
    [FromHeader(Name = "X-Trusted-Tenant")]
    string TenantId);

sealed class TenantRecord(string tenant, string secret, string status)
{
    public string Tenant { get; } = tenant;
    public string Secret { get; } = secret;
    public string Status { get; set; } = status;
}
