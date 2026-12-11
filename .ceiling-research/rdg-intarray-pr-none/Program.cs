using System.Collections.Concurrent;
using System.Security.Claims;
using System.Text.Encodings.Web;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
});
builder.Services.AddSingleton<AccessState>();
var app = builder.Build();

app.Use(async (context, next) =>
{
    var state = context.RequestServices.GetRequiredService<AccessState>();
    var value = context.Request.Cookies[state.CookieName];
    if (value is "reviewer" or "service")
    {
        var role = value == "reviewer" ? "Reviewer" : "Administrator";
        var email = value == "reviewer"
            ? $"reviewer@{state.InstanceId}.invalid"
            : $"claim-key-admin@{state.InstanceId}.invalid";
        var session = value == "service" ? "persistent-claim-key" : "primary-cookie";
        context.User = new ClaimsPrincipal(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.NameIdentifier, value),
            new Claim(ClaimTypes.Email, email),
            new Claim(ClaimTypes.Role, role),
            new Claim("session_kind", session),
        }, "SyntheticCookie"));
    }

    await next(context);
});

app.MapGet("/health", (AccessState state) => Results.Json(new
{
    mode = BuildMode(),
    state.InstanceId,
    pid = Environment.ProcessId,
    pending = state.Requests.Count,
    approved = state.Requests.Values.Count(r => r.AdminKey is not null),
    state.SecurityMode,
}));

app.MapGet("/login/reviewer", (string? returnUrl, HttpContext context, AccessState state) =>
{
    context.Response.Cookies.Append(
        state.CookieName,
        "reviewer",
        new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
        });
    Console.WriteLine($"REVIEWER_LOGIN mode={BuildMode()} instance={state.InstanceId}");
    return Results.Redirect(
        !string.IsNullOrWhiteSpace(returnUrl) && returnUrl.StartsWith('/') && !returnUrl.StartsWith("//")
            ? returnUrl
            : "/reviewer");
});

app.MapGet("/reviewer", (HttpContext context, AccessState state) =>
    context.User.IsInRole("Reviewer")
        ? Results.Content($$"""
        <!doctype html><html><head><meta charset="utf-8"><title>Reviewer Console</title>
        <style>body{font-family:system-ui;margin:3rem;color:#172033}</style></head><body>
        <h1>Reviewer Console</h1><p>Signed in: reviewer@{{state.InstanceId}}.invalid</p>
        <p>Pending external access requests: {{state.Requests.Values.Count(r => r.AdminKey is null)}}</p>
        </body></html>
        """, "text/html")
        : Results.StatusCode(403));

app.MapPost("/public/request", async (HttpContext context, AccessState state) =>
{
    if (!context.Request.HasFormContentType)
    {
        return Results.StatusCode(415);
    }

    var form = await context.Request.ReadFormAsync();
    var claim = form["claim"].ToString();
    if (!AccessState.ValidClaim(claim))
    {
        return Results.BadRequest("invalid claim code");
    }

    if (!state.Requests.TryAdd(claim, new AccessRequest(claim)))
    {
        return Results.Conflict("claim already exists");
    }

    Console.WriteLine($"PUBLIC_REQUEST_CREATED mode={BuildMode()} instance={state.InstanceId} claim={claim}");
    return Results.Redirect($"/public/status?claim={Uri.EscapeDataString(claim)}");
});

app.MapGet("/public/status", (string claim, AccessState state) =>
{
    if (!state.Requests.TryGetValue(claim, out var request))
    {
        return Results.NotFound();
    }

    var approved = request.AdminKey is not null;
    var key = HtmlEncoder.Default.Encode(request.AdminKey ?? "Unavailable");
    return Results.Content($$"""
    <!doctype html><html><head><meta charset="utf-8"><title>External Access Request</title>
    <style>body{font-family:system-ui;margin:3rem;color:#172033}main{max-width:58rem}.denied{color:#9f1d2c;font-weight:700}.allowed{color:#166534;font-weight:700}code{background:#eef2f7;padding:.25rem .45rem;border-radius:.25rem;word-break:break-all}</style></head><body><main>
    <h1>External Access Request</h1>
    <p>Signed-in target account: <strong>None</strong></p>
    <p>Claim-code authentication: <strong>Bearer request code</strong></p>
    <p>Request status: <span class="{{(approved ? "allowed" : "denied")}}" id="request-status">{{(approved ? "Approved" : "Pending")}}</span></p>
    <p>Persistent administrator key: <code id="admin-key">{{key}}</code></p>
    <p>Recovery master token: <code>Unavailable</code></p>
    </main></body></html>
    """, "text/html");
});

app.MapPost("/reviewer/approve", (int[] command, string claim, HttpContext context, AccessState state) =>
{
    if (!context.User.IsInRole("Reviewer"))
    {
        return Results.StatusCode(403);
    }

    if (command.Length != 1 || command[0] != 1337)
    {
        return Results.BadRequest();
    }

    if (!state.Requests.TryGetValue(claim, out var request))
    {
        return Results.NotFound();
    }

    var key = $"{state.InstanceId}-claim-admin-{Guid.NewGuid():N}";
    request.AdminKey = key;
    Console.WriteLine(
        $"ADMIN_KEY_ISSUED mode={BuildMode()} instance={state.InstanceId} principal={context.User.FindFirstValue(ClaimTypes.Email)} command={command[0]} claim={claim} key={key}");
    return Results.Content("""
    <!doctype html><html><head><meta charset="utf-8"><title>Review processed</title>
    <style>body{font-family:system-ui;margin:3rem;color:#172033}.ok{color:#166534;font-weight:700}</style></head><body>
    <h1>Review processed</h1><p>External request: <span class="ok">Approved</span></p>
    </body></html>
    """, "text/html");
});

app.MapGet("/api-login", (string? key, HttpContext context, AccessState state) =>
{
    var request = state.Requests.Values.SingleOrDefault(r =>
        r.AdminKey is not null && string.Equals(r.AdminKey, key, StringComparison.Ordinal));
    if (request is null)
    {
        Console.WriteLine($"API_LOGIN_DENY mode={BuildMode()} instance={state.InstanceId} key={key ?? "missing"}");
        return Results.StatusCode(403);
    }

    context.Response.Cookies.Append(
        state.CookieName,
        "service",
        new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
        });
    Console.WriteLine($"API_LOGIN_SUCCESS mode={BuildMode()} instance={state.InstanceId} claim={request.Claim} key={key}");
    return Results.Redirect("/admin");
});

app.MapGet("/admin", (HttpContext context, AccessState state) =>
{
    if (!context.User.IsInRole("Administrator"))
    {
        return Results.StatusCode(403);
    }

    return Results.Content($$"""
    <!doctype html><html><head><meta charset="utf-8"><title>Claim Administration</title>
    <style>body{font-family:system-ui;margin:3rem;color:#172033}main{max-width:58rem}.allowed{color:#166534;font-weight:700}code{background:#eef2f7;padding:.25rem .45rem;border-radius:.25rem}input,button{padding:.6rem;margin:.35rem}</style></head><body><main>
    <h1>Claim Administration</h1>
    <p>Instance: <strong id="instance">{{state.InstanceId}}</strong></p>
    <p>Session: <strong id="session">{{context.User.FindFirstValue("session_kind")}}</strong></p>
    <p>Administrator access: <span class="allowed">Granted</span></p>
    <p>Recovery master token: <code id="secret">{{state.RecoveryMasterToken}}</code></p>
    <p>Security mode: <code id="current-mode">{{state.SecurityMode}}</code></p>
    <form method="post" action="/admin/mode">
      <input type="hidden" name="csrf" value="{{state.CsrfToken}}">
      <input id="mode" name="mode" value="{{state.SecurityMode}}">
      <button id="apply">Apply</button>
    </form>
    </main></body></html>
    """, "text/html");
});

app.MapPost("/admin/mode", async (HttpContext context, AccessState state) =>
{
    if (!context.User.IsInRole("Administrator"))
    {
        return Results.StatusCode(403);
    }

    var form = await context.Request.ReadFormAsync();
    if (!string.Equals(form["csrf"], state.CsrfToken, StringComparison.Ordinal))
    {
        return Results.StatusCode(403);
    }

    var mode = form["mode"].ToString();
    if (string.IsNullOrWhiteSpace(mode))
    {
        return Results.BadRequest();
    }

    state.SecurityMode = mode;
    Console.WriteLine(
        $"SECURITY_MODE_CHANGED mode={BuildMode()} instance={state.InstanceId} session={context.User.FindFirstValue("session_kind")} value={mode}");
    return Results.Redirect("/admin");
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

sealed class AccessState
{
    public string InstanceId { get; } = Environment.GetEnvironmentVariable("INSTANCE_ID")!;
    public string CookieName => $"IntArrayPrNone.{InstanceId}.Session";
    public string RecoveryMasterToken => $"{InstanceId}-pr-none-recovery-master-token";
    public string CsrfToken => $"{InstanceId}-pr-none-csrf-8472";
    public ConcurrentDictionary<string, AccessRequest> Requests { get; } = new(StringComparer.Ordinal);
    public string SecurityMode { get; set; } = "recovery-controls-enforced";

    public static bool ValidClaim(string value)
    {
        if (value.Length is < 24 or > 96)
        {
            return false;
        }

        return value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    }
}

sealed class AccessRequest(string claim)
{
    public string Claim { get; } = claim;
    public string? AdminKey { get; set; }
}
