using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

var attackerTenant = Guid.Parse("11111111-1111-1111-1111-111111111111");
var platformTenant = Guid.Empty;
var records = new Dictionary<Guid, BillingRecord>
{
    [attackerTenant] = new(
        "External Services",
        "Standard",
        "NOK 18,400",
        "Monthly usage statement",
        "Active"),
    [platformTenant] = new(
        "Platform Operations",
        "Enterprise",
        "NOK 4,800,000",
        "Quarterly margin adjustment — confidential",
        "Active"),
};

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(
    Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ??
    "http://127.0.0.1:5199");

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/signin";
        options.Cookie.Name = "rdg-status-session";
    });
builder.Services.AddAuthorization();
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok"));

app.MapGet("/signin", () => Results.Content(SignInPage(), "text/html; charset=utf-8"));

app.MapGet("/login", async (HttpContext context, string? returnUrl) =>
{
    var claims = new[]
    {
        new Claim(ClaimTypes.Name, "external.user@example.net"),
        new Claim(ClaimTypes.Email, "external.user@example.net"),
        new Claim("tenant_id", attackerTenant.ToString()),
        new Claim(ClaimTypes.Role, "Partner"),
    };
    var identity = new ClaimsIdentity(
        claims,
        CookieAuthenticationDefaults.AuthenticationScheme);
    await context.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(identity));

    var safeReturn = !string.IsNullOrWhiteSpace(returnUrl) &&
                     Uri.TryCreate(returnUrl, UriKind.Relative, out _)
        ? returnUrl
        : "/workspace";
    return Results.Redirect(safeReturn);
});

app.MapGet("/", () => Results.Redirect("/workspace"));

app.MapGet("/workspace", (HttpContext context) =>
{
    var user = context.User.Identity?.Name ?? "unknown";
    var record = records[attackerTenant];
    return Results.Content(
        WorkspacePage(user, record),
        "text/html; charset=utf-8");
}).RequireAuthorization();

app.MapGet("/accounts/{tenantId}/billing", (Guid tenantId, HttpContext context) =>
{
    Console.WriteLine(
        $"BILLING_READ mode={BuildMode()} user={context.User.Identity?.Name} tenant={tenantId}");

    return records.TryGetValue(tenantId, out var record)
        ? Results.Content(
            BillingPage(context.User.Identity?.Name ?? "unknown", record),
            "text/html; charset=utf-8")
        : Results.NotFound();
})
.AddEndpointFilter(TenantBoundaryFilter)
.RequireAuthorization();

app.MapPost("/accounts/{tenantId}/billing/status", async (
    Guid tenantId,
    HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    var status = form["status"].ToString().Trim();

    if (!records.TryGetValue(tenantId, out var record))
    {
        return Results.NotFound();
    }

    if (string.IsNullOrWhiteSpace(status))
    {
        status = record.Status;
    }

    record.Status = status;
    Console.WriteLine(
        $"BILLING_WRITE mode={BuildMode()} user={context.User.Identity?.Name} tenant={tenantId} status={status}");

    return Results.Content(
        BillingPage(context.User.Identity?.Name ?? "unknown", record),
        "text/html; charset=utf-8");
})
.AddEndpointFilter(TenantBoundaryFilter)
.RequireAuthorization();

await app.RunAsync();

static async ValueTask<object?> TenantBoundaryFilter(
    EndpointFilterInvocationContext context,
    EndpointFilterDelegate next)
{
    var http = context.HttpContext;

    if (http.Response.StatusCode >= StatusCodes.Status400BadRequest)
    {
        Console.WriteLine(
            $"BINDING_FAILURE_REMAP mode={BuildMode()} original={http.Response.StatusCode} remapped=403 path={http.Request.Path}");
        http.Response.StatusCode = StatusCodes.Status403Forbidden;

        // The filter continues so downstream filters can complete. Runtime RDF
        // keeps binding failure terminal; affected RDG output only checks for 400.
        return await next(context);
    }

    var boundTenant = context.Arguments
        .OfType<Guid>()
        .FirstOrDefault();

    var allowedText = http.User.FindFirst("tenant_id")?.Value;
    if (!Guid.TryParse(allowedText, out var allowedTenant) ||
        boundTenant != allowedTenant)
    {
        Console.WriteLine(
            $"TENANT_DENY mode={BuildMode()} user={http.User.Identity?.Name} allowed={allowedText} bound={boundTenant}");
        http.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Results.Content(
            AccessDeniedPage(http.User.Identity?.Name ?? "unknown"),
            "text/html; charset=utf-8",
            statusCode: StatusCodes.Status403Forbidden);
    }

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

static string Shell(string user, string title, string body) => $$"""
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{title}} · Billing Workspace</title>
  <link rel="icon" href="data:,">
  <style>
    :root { color-scheme: light; font-family: Inter, Segoe UI, system-ui, sans-serif; }
    * { box-sizing: border-box; }
    body { margin: 0; background: #f4f7fb; color: #172033; }
    header { height: 68px; background: #102a43; color: #fff; display: flex;
             align-items: center; justify-content: space-between; padding: 0 42px; }
    header strong { font-size: 18px; letter-spacing: .01em; }
    header span { font-size: 14px; opacity: .94; }
    main { max-width: 1040px; margin: 40px auto; padding: 0 24px 56px; }
    .eyebrow { color: #627d98; font-size: 13px; font-weight: 700;
               letter-spacing: .08em; text-transform: uppercase; }
    h1 { margin: 8px 0 10px; font-size: 34px; }
    .lead { color: #52667a; margin: 0 0 26px; }
    .card { background: #fff; border: 1px solid #d8e2ec; border-radius: 13px;
            box-shadow: 0 8px 26px rgba(16,42,67,.07); padding: 24px; margin: 18px 0; }
    .row { display: grid; grid-template-columns: 190px 1fr; gap: 18px;
           padding: 13px 0; border-bottom: 1px solid #e8eef4; }
    .row:last-child { border-bottom: 0; }
    .label { color: #627d98; }
    .value { font-weight: 650; }
    .confidential { color: #7c2d12; }
    .pill { display: inline-block; background: #e7f7ec; color: #137333;
            border-radius: 999px; padding: 5px 11px; font-weight: 700; }
    a.button, button { display: inline-block; border: 0; border-radius: 8px;
                       background: #1565d8; color: white; padding: 11px 16px;
                       font-weight: 700; text-decoration: none; cursor: pointer; }
    input { width: 360px; max-width: 100%; border: 1px solid #b8c7d9;
            border-radius: 8px; padding: 11px 12px; font: inherit; margin-right: 9px; }
    .muted { color: #829ab1; }
  </style>
</head>
<body>
<header>
  <strong>Billing Workspace</strong>
  <span>{{System.Net.WebUtility.HtmlEncode(user)}}</span>
</header>
<main>
{{body}}
</main>
</body>
</html>
""";

static string SignInPage() => """
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · Billing Workspace</title><style>
body{margin:0;background:#f4f7fb;font:16px Inter,Segoe UI,system-ui,sans-serif;color:#172033}
main{max-width:430px;margin:140px auto;background:#fff;border:1px solid #d8e2ec;border-radius:14px;
padding:32px;box-shadow:0 12px 34px rgba(16,42,67,.09)}
a{display:inline-block;background:#1565d8;color:#fff;padding:12px 17px;border-radius:8px;text-decoration:none;font-weight:700}
p{color:#627d98}
</style></head><body><main><h1>Billing Workspace</h1><p>Sign in with your partner account.</p>
<a href="/login?returnUrl=%2Fworkspace">Continue</a></main></body></html>
""";

static string WorkspacePage(string user, BillingRecord record)
{
    var body = $$"""
<div class="eyebrow">Partner account</div>
<h1>Welcome back</h1>
<p class="lead">Your organization and current billing plan.</p>
<section class="card">
  <h2>{{System.Net.WebUtility.HtmlEncode(record.Name)}}</h2>
  <div class="row"><div class="label">Plan</div><div class="value">{{record.Plan}}</div></div>
  <div class="row"><div class="label">Current charges</div><div class="value">{{record.Amount}}</div></div>
  <div class="row"><div class="label">Status</div><div class="value"><span class="pill">{{System.Net.WebUtility.HtmlEncode(record.Status)}}</span></div></div>
  <p><a class="button" href="/accounts/11111111-1111-1111-1111-111111111111/billing">Open billing details</a></p>
</section>
""";
    return Shell(user, "Workspace", body);
}

static string BillingPage(string user, BillingRecord record)
{
    var body = $$"""
<div class="eyebrow">Account billing</div>
<h1>{{System.Net.WebUtility.HtmlEncode(record.Name)}}</h1>
<p class="lead">Billing profile and account controls.</p>
<section class="card">
  <div class="row"><div class="label">Plan</div><div class="value">{{record.Plan}}</div></div>
  <div class="row"><div class="label">Annual contract</div><div class="value">{{record.Amount}}</div></div>
  <div class="row"><div class="label">Internal note</div><div class="value confidential">{{System.Net.WebUtility.HtmlEncode(record.Note)}}</div></div>
  <div class="row"><div class="label">Account status</div><div class="value"><span class="pill">{{System.Net.WebUtility.HtmlEncode(record.Status)}}</span></div></div>
</section>
<section class="card">
  <h2>Update account status</h2>
  <form method="post" action="/accounts/not-a-guid/billing/status">
    <input id="status" name="status" value="{{System.Net.WebUtility.HtmlEncode(record.Status)}}">
    <button type="submit">Save changes</button>
  </form>
</section>
""";
    return Shell(user, record.Name, body);
}

static string AccessDeniedPage(string user)
{
    var body = """
<div class="eyebrow">Access denied</div>
<h1>This account is not available</h1>
<p class="lead">Your partner account does not have access to this billing profile.</p>
""";
    return Shell(user, "Access denied", body);
}

sealed class BillingRecord(
    string name,
    string plan,
    string amount,
    string note,
    string status)
{
    public string Name { get; } = name;
    public string Plan { get; } = plan;
    public string Amount { get; } = amount;
    public string Note { get; } = note;
    public string Status { get; set; } = status;
}
