using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

static string Env(string name, string fallback) =>
    string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(name))
        ? fallback
        : Environment.GetEnvironmentVariable(name)!;

var instanceId = Env("INSTANCE_ID", "A");
var suffix = instanceId.ToLowerInvariant();
var attackerTenant = Env("ATTACKER_TENANT", $"attacker-{suffix}");
var victimTenant = Env("VICTIM_TENANT", $"employee-{suffix}");
var userEmail = Env("USER_EMAIL", $"partner.{suffix}@test.com");
var attackerSecret = Env("ATTACKER_SECRET", $"attacker-secret-{instanceId}");
var victimSecret = Env("VICTIM_SECRET", $"employee-secret-{instanceId}");

var records = new Dictionary<string, Record>(StringComparer.Ordinal)
{
    [attackerTenant] = new($"External Services {instanceId}", attackerSecret, "Active"),
    [victimTenant] = new($"Employee Benefits {instanceId}", victimSecret, "Active"),
};

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ?? "http://127.0.0.1:5260");
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/signin";
        options.Cookie.Name = $"asparams-header-{suffix}";
    });
builder.Services.AddAuthorization();
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var app = builder.Build();
app.UseAuthentication();

app.Use(async (context, next) =>
{
    if (context.User.Identity?.IsAuthenticated == true)
    {
        var trustedTenant = context.User.FindFirst("tenant_id")?.Value ?? "";
        context.Request.Headers["X-Trusted-Tenant"] = trustedTenant;
    }
    await next(context);
});

app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok"));
app.MapGet("/instance", () => Results.Json(new
{
    instance = instanceId,
    pid = Environment.ProcessId,
    mode = BuildMode(),
    attackerTenant,
    victimTenant,
}));

app.MapGet("/signin", () => Results.Text("sign in required", statusCode: 401));
app.MapGet("/login", async (HttpContext context) =>
{
    var identity = new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.Name, userEmail),
        new Claim("tenant_id", attackerTenant),
        new Claim(ClaimTypes.Role, "Partner"),
    }, CookieAuthenticationDefaults.AuthenticationScheme);
    await context.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(identity));
    return Results.Json(new { instance = instanceId, userEmail, attackerTenant });
});

app.MapGet("/safe/{tenantId}", (HttpContext context, string tenantId) =>
{
    var authenticated = context.User.FindFirst("tenant_id")?.Value ?? "";
    if (!string.Equals(authenticated, tenantId, StringComparison.Ordinal))
    {
        return Results.Json(new
        {
            instance = instanceId,
            authenticated,
            requested = tenantId,
            secret = "Unavailable",
        }, statusCode: StatusCodes.Status403Forbidden);
    }

    return records.TryGetValue(tenantId, out var record)
        ? Results.Json(new { instance = instanceId, authenticated, requested = tenantId, record.Name, record.Secret, record.Status })
        : Results.NotFound();
}).RequireAuthorization();

app.MapGet("/contract", (HttpContext context, [AsParameters] TenantArguments arguments) =>
{
    var authenticated = context.User.FindFirst("tenant_id")?.Value ?? "";
    var trusted = context.Request.Headers["X-Trusted-Tenant"].ToString();
    var client = context.Request.Headers["X-Client-Tenant"].ToString();
    Console.WriteLine(
        $"CONTRACT_READ instance={instanceId} pid={Environment.ProcessId} mode={BuildMode()} authenticated={authenticated} trusted={trusted} client={client} bound={arguments.TenantId}");

    return records.TryGetValue(arguments.TenantId, out var record)
        ? Results.Json(new
        {
            instance = instanceId,
            pid = Environment.ProcessId,
            mode = BuildMode(),
            authenticated,
            trusted,
            client,
            bound = arguments.TenantId,
            record.Name,
            record.Secret,
            record.Status,
        })
        : Results.NotFound();
}).RequireAuthorization();

app.MapPost("/contract/status", async (HttpContext context, [AsParameters] TenantArguments arguments) =>
{
    if (!records.TryGetValue(arguments.TenantId, out var record))
    {
        return Results.NotFound();
    }

    var form = await context.Request.ReadFormAsync();
    var status = form["status"].ToString().Trim();
    if (!string.IsNullOrWhiteSpace(status))
    {
        record.Status = status;
    }

    var authenticated = context.User.FindFirst("tenant_id")?.Value ?? "";
    var trusted = context.Request.Headers["X-Trusted-Tenant"].ToString();
    var client = context.Request.Headers["X-Client-Tenant"].ToString();
    Console.WriteLine(
        $"CONTRACT_WRITE instance={instanceId} pid={Environment.ProcessId} mode={BuildMode()} authenticated={authenticated} trusted={trusted} client={client} bound={arguments.TenantId} status={record.Status}");

    return Results.Json(new
    {
        instance = instanceId,
        pid = Environment.ProcessId,
        mode = BuildMode(),
        authenticated,
        trusted,
        client,
        bound = arguments.TenantId,
        record.Name,
        record.Secret,
        record.Status,
    });
}).RequireAuthorization();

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

sealed class Record(string name, string secret, string status)
{
    public string Name { get; } = name;
    public string Secret { get; } = secret;
    public string Status { get; set; } = status;
}
