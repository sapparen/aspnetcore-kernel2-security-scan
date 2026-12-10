var protectedTenant = Guid.Empty;
var records = new Dictionary<Guid, BillingRecord>
{
    [protectedTenant] = new(
        "Platform Operations",
        "billing-admin-password=OpsVault#8472",
        "Active"),
};

const string expectedApiKey = "synthetic-operator-key";

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(
    Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ??
    "http://127.0.0.1:5199");
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var app = builder.Build();

app.MapGet("/health", () => Results.Text("ok"));

app.MapGet("/accounts/{tenantId}/billing", (Guid tenantId) =>
{
    Console.WriteLine($"BILLING_READ mode={BuildMode()} tenant={tenantId}");
    return records.TryGetValue(tenantId, out var record)
        ? Results.Json(new
        {
            record.Name,
            record.Secret,
            record.Status,
        })
        : Results.NotFound();
})
.AddEndpointFilter(ApiKeyAndBindingFailureFilter);

app.MapPost("/accounts/{tenantId}/billing/status", async (
    Guid tenantId,
    HttpContext context) =>
{
    if (!records.TryGetValue(tenantId, out var record))
    {
        return Results.NotFound();
    }

    var form = await context.Request.ReadFormAsync();
    var status = form["status"].ToString().Trim();
    if (!string.IsNullOrWhiteSpace(status))
    {
        record.Status = status;
    }

    Console.WriteLine(
        $"BILLING_WRITE mode={BuildMode()} tenant={tenantId} status={record.Status}");
    return Results.Json(new
    {
        record.Name,
        record.Secret,
        record.Status,
    });
})
.AddEndpointFilter(ApiKeyAndBindingFailureFilter);

await app.RunAsync();

static async ValueTask<object?> ApiKeyAndBindingFailureFilter(
    EndpointFilterInvocationContext context,
    EndpointFilterDelegate next)
{
    var http = context.HttpContext;

    // A shared error-normalization branch changes binding failures to the
    // application's standard 403 response, then continues so downstream
    // endpoint filters can finalize telemetry. Runtime RequestDelegateFactory
    // treats the failed binding as terminal. Affected RDG output only checks
    // whether the final status is exactly 400.
    if (http.Response.StatusCode >= StatusCodes.Status400BadRequest)
    {
        Console.WriteLine(
            $"BINDING_FAILURE_REMAP mode={BuildMode()} original={http.Response.StatusCode} remapped=403 path={http.Request.Path}");
        http.Response.StatusCode = StatusCodes.Status403Forbidden;
        return await next(context);
    }

    var suppliedApiKey = http.Request.Headers["X-Operator-Key"].ToString();
    if (!string.Equals(
            suppliedApiKey,
            expectedApiKey,
            StringComparison.Ordinal))
    {
        Console.WriteLine(
            $"API_KEY_DENY mode={BuildMode()} path={http.Request.Path}");
        return Results.Text(
            "Forbidden",
            statusCode: StatusCodes.Status403Forbidden);
    }

    Console.WriteLine($"API_KEY_ALLOW mode={BuildMode()} path={http.Request.Path}");
    return await next(context);
}

static string BuildMode()
{
#if RDG_ENABLED
    return "generated";
#else
    return "runtime";
#endif
}

sealed class BillingRecord(string name, string secret, string status)
{
    public string Name { get; } = name;
    public string Secret { get; } = secret;
    public string Status { get; set; } = status;
}
