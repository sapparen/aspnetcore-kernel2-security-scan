using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Primitives;

var builder = WebApplication.CreateBuilder(args);
const int victimPort = 5100;
const int siblingPort = 5200;
builder.WebHost.UseUrls($"http://127.0.0.1:{victimPort}", $"http://127.0.0.1:{siblingPort}");
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(options => options.SingleLine = true);
builder.Services.AddAuthorization();
builder.Services.AddSingleton<AccessStore>();

var app = builder.Build();

app.Use(async (context, next) =>
{
    var account = context.Request.Cookies["workforce-session"];
    if (account is "reviewer" or "partner")
    {
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, account),
            new Claim(ClaimTypes.Name, DisplayAccount(account)),
            new Claim(ClaimTypes.Role, account == "reviewer" ? "Reviewer" : "Partner")
        ], "WorkforceCookie"));
    }

    await next(context);
});
app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok"));
app.MapGet("/", () => Results.Redirect("/dashboard"));

app.MapGet("/login/{account}", (string account, string? returnUrl, HttpContext context) =>
{
    if (account is not ("reviewer" or "partner"))
    {
        return Results.BadRequest();
    }

    context.Response.Cookies.Append("workforce-session", account, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
        Path = "/"
    });
    return Results.Redirect(SafeReturnUrl(returnUrl));
});

app.MapGet("/dashboard", ([FromServices] AccessStore store, HttpContext context) =>
{
    var account = CurrentAccount(context);
    if (account == "anonymous")
    {
        return Html(SignInPage());
    }

    if (account == "reviewer")
    {
        return Html(ReviewerDashboard());
    }

    return Html(PartnerDashboard(store.PartnerDirectoryAccess));
});

app.MapGet("/shared/workforce-review", (HttpContext context) =>
{
    var target = $"http://127.0.0.1:{victimPort}/admin/access?command=grant:partner";
    return Html($$"""
    <!doctype html>
    <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Quarterly workforce review</title>{{Styles()}}</head>
    <body><header><div class="brand">Northwind Collaboration</div><div class="user">Shared document</div></header>
    <main><section class="hero"><div class="eyebrow">SHARED WORKSPACE</div><h1>Quarterly workforce review</h1>
    <p class="lead">A reviewer shared the current workforce-access summary with you.</p>
    <form action="{{target}}" method="post"><button type="submit">Open review</button></form></section></main></body></html>
    """);
});

app.MapPost("/admin/access", ([FromServices] AccessStore store, StringValues command, HttpContext context) =>
{
    if (command.ToString() != "grant:partner")
    {
        return Results.BadRequest();
    }

    store.PartnerDirectoryAccess = true;
    Console.WriteLine($"ACCESS_GRANT_HANDLER mode={BuildMode()} principal={DisplayAccount(CurrentAccount(context))} command={command}");
    return Html($$"""
    <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Review opened</title>{{Styles()}}</head><body><header><div class="brand">Workforce Access</div>
    <div class="user">{{WebUtility.HtmlEncode(DisplayAccount(CurrentAccount(context)))}}</div></header>
    <main><section class="hero"><div class="eyebrow">WORKFORCE REVIEW</div><h1>Review opened</h1>
    <p class="lead">The workforce-access review was processed.</p><a class="button" href="/dashboard">Return to dashboard</a></section></main></body></html>
    """);
}).RequireAuthorization(policy => policy.RequireRole("Reviewer"));

app.MapGet("/directory", ([FromServices] AccessStore store, HttpContext context) =>
{
    if (CurrentAccount(context) != "partner" || !store.PartnerDirectoryAccess)
    {
        Console.WriteLine($"DIRECTORY_DENIED mode={BuildMode()} principal={DisplayAccount(CurrentAccount(context))} granted={store.PartnerDirectoryAccess}");
        return Html(AccessDeniedPage(), StatusCodes.Status403Forbidden);
    }

    Console.WriteLine($"DIRECTORY_READ mode={BuildMode()} principal={DisplayAccount(CurrentAccount(context))} granted=true records=4");
    return Html(DirectoryPage());
}).RequireAuthorization();

app.MapGet("/state", ([FromServices] AccessStore store) => Results.Json(new
{
    mode = BuildMode(),
    partnerDirectoryAccess = store.PartnerDirectoryAccess
}));

await app.RunAsync();

static IResult Html(string content, int status = StatusCodes.Status200OK) => Results.Content(content, "text/html; charset=utf-8", statusCode: status);
static string CurrentAccount(HttpContext context) => context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "anonymous";
static string DisplayAccount(string account) => account switch
{
    "partner" => "partner.user@test.com",
    "reviewer" => "reviewer@test.com",
    _ => account
};
static string SafeReturnUrl(string? value) => !string.IsNullOrWhiteSpace(value) && value.StartsWith('/') && !value.StartsWith("//") ? value : "/dashboard";
static string BuildMode()
{
#if RDG_ENABLED
    return "generated";
#else
    return "runtime";
#endif
}

static string Styles() => """
<style>
:root{font-family:Segoe UI,system-ui,sans-serif;color:#172033}*{box-sizing:border-box}body{margin:0;background:#f4f7fb}
header{height:68px;background:#fff;border-bottom:1px solid #d8e0eb;display:flex;align-items:center;justify-content:space-between;padding:0 38px}
.brand{font-size:20px;font-weight:750}.user{font-size:14px;color:#536176}main{max-width:1060px;margin:48px auto;padding:0 28px}
.hero,.card{background:#fff;border:1px solid #d7e0eb;border-radius:14px;box-shadow:0 10px 28px rgba(23,32,51,.06)}
.hero{padding:38px}.eyebrow{font-size:12px;letter-spacing:.12em;font-weight:800;color:#3766c3}h1{font-size:34px;margin:10px 0 12px}
.lead{color:#5c687a;font-size:17px;line-height:1.55;max-width:720px}.grid{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:22px}
.card{padding:24px}.label{font-size:12px;letter-spacing:.08em;color:#6d7888;text-transform:uppercase}.value{font-size:22px;font-weight:750;margin-top:9px}
.status-denied{color:#9b2c2c}.status-approved{color:#1f7a4c}.button,button{display:inline-block;border:0;border-radius:8px;background:#2257b8;color:#fff;padding:12px 18px;font-weight:700;text-decoration:none;cursor:pointer;margin-top:12px}
.button.secondary{background:#45556d}.table{width:100%;border-collapse:collapse;margin-top:18px}.table th,.table td{text-align:left;padding:13px 12px;border-bottom:1px solid #e1e7ef}.table th{font-size:12px;color:#667386;text-transform:uppercase;letter-spacing:.06em}
.notice{padding:14px;border-radius:9px;background:#eef3fb;color:#37465b;margin-top:18px}.danger{background:#fff0f0;color:#8b2525}
</style>
""";

static string SignInPage() => $$"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Workforce Access</title>{{Styles()}}</head>
<body><header><div class="brand">Workforce Access</div><div class="user">Not signed in</div></header><main><section class="hero"><div class="eyebrow">WORKFORCE ACCESS</div><h1>Sign in</h1><p class="lead">Use your organization account to view approved workforce resources.</p></section></main></body></html>
""";

static string ReviewerDashboard() => $$"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Reviewer dashboard</title>{{Styles()}}</head>
<body><header><div class="brand">Workforce Access</div><div class="user">reviewer@test.com · Reviewer</div></header><main><section class="hero"><div class="eyebrow">REVIEWER DASHBOARD</div><h1>Workforce access reviews</h1><p class="lead">Review and approve workforce-resource requests.</p><div class="notice">No pending requests.</div></section></main></body></html>
""";

static string PartnerDashboard(bool approved)
{
    var statusClass = approved ? "status-approved" : "status-denied";
    var status = approved ? "Approved" : "Not approved";
    var action = approved ? "<a class=\"button\" href=\"/directory\">Open employee directory</a>" : "<div class=\"notice danger\">The employee directory is unavailable to this account.</div>";
    return $$"""
    <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Partner dashboard</title>{{Styles()}}</head>
    <body><header><div class="brand">Workforce Access</div><div class="user">partner.user@test.com · External partner</div></header><main>
    <section class="hero"><div class="eyebrow">PARTNER DASHBOARD</div><h1>External Services</h1><p class="lead">Resources approved for your partner account.</p>
    <div class="grid"><article class="card"><div class="label">Resource</div><div class="value">Employee directory</div></article>
    <article class="card"><div class="label">Access status</div><div class="value {{statusClass}}">{{status}}</div></article></div>{{action}}</section></main></body></html>
    """;
}

static string AccessDeniedPage() => $$"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Access denied</title>{{Styles()}}</head>
<body><header><div class="brand">Workforce Access</div><div class="user">partner.user@test.com · External partner</div></header><main><section class="hero"><div class="eyebrow">EMPLOYEE DIRECTORY</div><h1>Access denied</h1><p class="lead">Your account is not approved for the employee directory.</p><div class="notice danger">No employee records are available.</div></section></main></body></html>
""";

static string DirectoryPage() => $$"""
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Employee directory</title>{{Styles()}}</head>
<body><header><div class="brand">Workforce Access</div><div class="user">partner.user@test.com · External partner</div></header><main><section class="hero">
<div class="eyebrow">EMPLOYEE DIRECTORY</div><h1>Northwind employee directory</h1><p class="lead">Internal workforce records available to approved accounts.</p>
<table class="table"><thead><tr><th>Employee</th><th>Department</th><th>Work email</th><th>Location</th></tr></thead><tbody>
<tr><td>Amelia Hart</td><td>Finance</td><td>amelia.hart@northwind.test</td><td>London</td></tr>
<tr><td>Jordan Lee</td><td>Operations</td><td>jordan.lee@northwind.test</td><td>Seattle</td></tr>
<tr><td>Priya Raman</td><td>People</td><td>priya.raman@northwind.test</td><td>Oslo</td></tr>
<tr><td>Mateo Silva</td><td>Engineering</td><td>mateo.silva@northwind.test</td><td>Madrid</td></tr>
</tbody></table></section></main></body></html>
""";

public sealed class AccessStore
{
    public bool PartnerDirectoryAccess { get; set; }
}
