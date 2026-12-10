using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

var records = new Dictionary<string, ContractRecord>(StringComparer.Ordinal)
{
    ["attacker"] = new(
        "External Services",
        "Standard partner agreement",
        "NOK 18,400",
        "Monthly reconciliation",
        "Active"),
    ["employee"] = new(
        "Employee Benefits Ltd",
        "Enterprise benefits contract",
        "NOK 3,250,000",
        "Renewal discount approved — confidential",
        "Active"),
};

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(
    Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ??
    "http://127.0.0.1:5120");

builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/signin";
        options.Cookie.Name = "rdg-asparams-session";
    });
builder.Services.AddAuthorization();
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var app = builder.Build();

app.UseAuthentication();

// This represents a reverse proxy or authentication middleware that derives a
// trusted tenant from the authenticated principal and overwrites any client value.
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

app.MapGet("/signin", () => Results.Content(SignInPage(), "text/html; charset=utf-8"));

app.MapGet("/login", async (HttpContext context, string? returnUrl) =>
{
    var claims = new[]
    {
        new Claim(ClaimTypes.Name, "partner.user@example.net"),
        new Claim(ClaimTypes.Email, "partner.user@example.net"),
        new Claim("tenant_id", "attacker"),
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
    var record = records["attacker"];
    return Results.Content(
        WorkspacePage(context.User.Identity?.Name ?? "unknown", record),
        "text/html; charset=utf-8");
}).RequireAuthorization();

app.MapGet("/contracts", (
    HttpContext context,
    [AsParameters] TenantArguments arguments) =>
{
    var authenticatedTenant = context.User.FindFirst("tenant_id")?.Value ?? "";
    Console.WriteLine(
        $"CONTRACT_READ mode={BuildMode()} user={context.User.Identity?.Name} authenticated={authenticatedTenant} trusted={context.Request.Headers["X-Trusted-Tenant"]} client={context.Request.Headers["X-Client-Tenant"]} bound={arguments.TenantId}");

    return records.TryGetValue(arguments.TenantId, out var record)
        ? Results.Content(
            ContractPage(context.User.Identity?.Name ?? "unknown", record),
            "text/html; charset=utf-8")
        : Results.NotFound();
})
.RequireAuthorization();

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

    if (string.IsNullOrWhiteSpace(status))
    {
        status = record.Status;
    }

    record.Status = status;
    var authenticatedTenant = context.User.FindFirst("tenant_id")?.Value ?? "";
    Console.WriteLine(
        $"CONTRACT_WRITE mode={BuildMode()} user={context.User.Identity?.Name} authenticated={authenticatedTenant} trusted={context.Request.Headers["X-Trusted-Tenant"]} client={context.Request.Headers["X-Client-Tenant"]} bound={arguments.TenantId} status={status}");

    return Results.Content(
        ContractPage(context.User.Identity?.Name ?? "unknown", record),
        "text/html; charset=utf-8");
})
.RequireAuthorization();

await app.RunAsync();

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
  <title>{{title}} · Partner Contracts</title>
  <link rel="icon" href="data:,">
  <style>
    :root { color-scheme: light; font-family: Inter, Segoe UI, system-ui, sans-serif; }
    * { box-sizing: border-box; }
    body { margin: 0; background: #f5f7fb; color: #172033; }
    header { height: 68px; background: #243b53; color: #fff; display: flex;
             align-items: center; justify-content: space-between; padding: 0 42px; }
    header strong { font-size: 18px; letter-spacing: .01em; }
    header span { font-size: 14px; opacity: .94; }
    main { max-width: 1040px; margin: 40px auto; padding: 0 24px 56px; }
    .eyebrow { color: #627d98; font-size: 13px; font-weight: 700;
               letter-spacing: .08em; text-transform: uppercase; }
    h1 { margin: 8px 0 10px; font-size: 34px; }
    .lead { color: #52667a; margin: 0 0 26px; }
    .card { background: #fff; border: 1px solid #d8e2ec; border-radius: 13px;
            box-shadow: 0 8px 26px rgba(36,59,83,.07); padding: 24px; margin: 18px 0; }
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
  </style>
</head>
<body>
<header>
  <strong>Partner Contracts</strong>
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
<title>Sign in · Partner Contracts</title><style>
body{margin:0;background:#f5f7fb;font:16px Inter,Segoe UI,system-ui,sans-serif;color:#172033}
main{max-width:430px;margin:140px auto;background:#fff;border:1px solid #d8e2ec;border-radius:14px;
padding:32px;box-shadow:0 12px 34px rgba(36,59,83,.09)}
a{display:inline-block;background:#1565d8;color:#fff;padding:12px 17px;border-radius:8px;text-decoration:none;font-weight:700}
p{color:#627d98}
</style></head><body><main><h1>Partner Contracts</h1><p>Sign in with your partner account.</p>
<a href="/login?returnUrl=%2Fworkspace">Continue</a></main></body></html>
""";

static string WorkspacePage(string user, ContractRecord record)
{
    var body = $$"""
<div class="eyebrow">Partner workspace</div>
<h1>{{System.Net.WebUtility.HtmlEncode(record.Name)}}</h1>
<p class="lead">Your organization and active agreement.</p>
<section class="card">
  <div class="row"><div class="label">Agreement</div><div class="value">{{System.Net.WebUtility.HtmlEncode(record.Agreement)}}</div></div>
  <div class="row"><div class="label">Current value</div><div class="value">{{record.Amount}}</div></div>
  <div class="row"><div class="label">Review status</div><div class="value"><span class="pill">{{System.Net.WebUtility.HtmlEncode(record.Status)}}</span></div></div>
  <p><a class="button" href="/contracts">Open contract</a></p>
</section>
""";
    return Shell(user, record.Name, body);
}

static string ContractPage(string user, ContractRecord record)
{
    var body = $$"""
<div class="eyebrow">Contract record</div>
<h1>{{System.Net.WebUtility.HtmlEncode(record.Name)}}</h1>
<p class="lead">Commercial terms and review controls.</p>
<section class="card">
  <div class="row"><div class="label">Agreement</div><div class="value">{{System.Net.WebUtility.HtmlEncode(record.Agreement)}}</div></div>
  <div class="row"><div class="label">Contract value</div><div class="value">{{record.Amount}}</div></div>
  <div class="row"><div class="label">Internal note</div><div class="value confidential">{{System.Net.WebUtility.HtmlEncode(record.Note)}}</div></div>
  <div class="row"><div class="label">Review status</div><div class="value"><span class="pill">{{System.Net.WebUtility.HtmlEncode(record.Status)}}</span></div></div>
</section>
<section class="card">
  <h2>Update review status</h2>
  <form method="post" action="/contracts/status">
    <input id="status" name="status" value="{{System.Net.WebUtility.HtmlEncode(record.Status)}}">
    <button type="submit">Save changes</button>
  </form>
</section>
""";
    return Shell(user, record.Name, body);
}

public readonly record struct TenantArguments(
    [property: FromHeader(Name = "X-Client-Tenant")]
    [FromHeader(Name = "X-Trusted-Tenant")]
    string TenantId);

sealed class ContractRecord(
    string name,
    string agreement,
    string amount,
    string note,
    string status)
{
    public string Name { get; } = name;
    public string Agreement { get; } = agreement;
    public string Amount { get; } = amount;
    public string Note { get; } = note;
    public string Status { get; set; } = status;
}
