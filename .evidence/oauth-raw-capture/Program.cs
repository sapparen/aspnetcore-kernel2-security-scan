using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OAuth;

const string origin = "http://127.0.0.1:5100";
var callbackEvents = new ConcurrentQueue<string>();
var customerStatus = "Active";

var builder = WebApplication.CreateBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
});

builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = "TestOAuth";
    })
    .AddCookie(options =>
    {
        options.Cookie.Name = "CustomerPortal.Session";
        options.LoginPath = "/signin";
        options.AccessDeniedPath = "/denied";
    })
    .AddOAuth("TestOAuth", options =>
    {
        options.ClientId = "local-client";
        options.ClientSecret = "local-secret";
        options.CallbackPath = "/signin-test";
        options.AuthorizationEndpoint = $"{origin}/_authorize";
        options.TokenEndpoint = $"{origin}/_token";
        options.UserInformationEndpoint = $"{origin}/_userinfo";
        options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.CorrelationCookie.Name = "CustomerPortal.Correlation";
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.None;
        options.CorrelationCookie.SameSite = SameSiteMode.Lax;
        options.ClaimActions.MapJsonKey(ClaimTypes.NameIdentifier, "sub");
        options.ClaimActions.MapJsonKey(ClaimTypes.Email, "email");

        options.Events = new OAuthEvents
        {
            OnCreatingTicket = async context =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"{origin}/_userinfo");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.AccessToken);
                using var response = await context.Backchannel.SendAsync(request, context.HttpContext.RequestAborted);
                response.EnsureSuccessStatusCode();
                using var user = JsonDocument.Parse(
                    await response.Content.ReadAsStringAsync(context.HttpContext.RequestAborted));

                var email = user.RootElement.GetProperty("email").GetString();
                var hostedDomain = user.RootElement.TryGetProperty("hd", out var hd)
                    ? hd.GetString()
                    : null;

                context.Identity?.AddClaim(new Claim(ClaimTypes.Email, email ?? "unknown"));

                if (string.Equals(hostedDomain, "corp.invalid", StringComparison.Ordinal))
                {
                    var allowed = $"ON_CREATING_TICKET email={email} hd={hostedDomain} action=ALLOW";
                    callbackEvents.Enqueue(allowed);
                    Console.WriteLine(allowed);
                    return;
                }

                var rejected = $"ON_CREATING_TICKET email={email} hd={hostedDomain} action=REJECT";
                callbackEvents.Enqueue(rejected);
                Console.WriteLine(rejected);
                context.Fail("External account rejected by tenant admission policy.");
            },
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok"));

app.MapGet("/", (HttpContext context) =>
    context.User.Identity?.IsAuthenticated == true
        ? Results.Redirect("/customers/42")
        : Results.Redirect("/signin"));

app.MapGet("/signin", (HttpContext context) =>
{
    var returnUrl = context.Request.Query["ReturnUrl"].ToString();
    if (string.IsNullOrWhiteSpace(returnUrl) || !returnUrl.StartsWith('/'))
    {
        returnUrl = "/customers/42";
    }

    var body = $$"""
    <main class="auth-card">
      <div class="brand">Customer Operations</div>
      <h1>Sign in</h1>
      <p class="subtle">Use your organization account to continue.</p>
      <a class="primary" href="/login?returnUrl={{UrlEncoder.Default.Encode(returnUrl)}}">Continue with SSO</a>
      <p class="footer">Authorized personnel only</p>
    </main>
    """;
    return Results.Content(Page("Sign in", body, signedInEmail: null), "text/html");
});

app.MapGet("/login", (HttpContext context) =>
{
    var returnUrl = context.Request.Query["returnUrl"].ToString();
    if (string.IsNullOrWhiteSpace(returnUrl) || !returnUrl.StartsWith('/'))
    {
        returnUrl = "/customers/42";
    }

    return Results.Challenge(
        new AuthenticationProperties { RedirectUri = returnUrl },
        ["TestOAuth"]);
});

app.MapGet("/customers/42", (HttpContext context) =>
{
    var email = context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown";
    var safeStatus = HtmlEncoder.Default.Encode(customerStatus);
    var body = $$"""
    <main class="content">
      <div class="breadcrumbs">Customers / C-0042</div>
      <div class="title-row">
        <div>
          <h1>Northwind Manufacturing</h1>
          <p class="subtle">Customer ID C-0042</p>
        </div>
        <span class="badge">{{safeStatus}}</span>
      </div>

      <section class="panel">
        <h2>Account details</h2>
        <dl>
          <div><dt>Service tier</dt><dd>Gold</dd></div>
          <div><dt>Annual contract</dt><dd>NOK 4,800,000</dd></div>
          <div><dt>Primary region</dt><dd>North Europe</dd></div>
          <div><dt>Internal note</dt><dd>Renewal discount approved — confidential</dd></div>
        </dl>
      </section>

      <section class="panel">
        <h2>Update account status</h2>
        <form method="post" action="/customers/42">
          <label for="status">Status</label>
          <input id="status" name="status" value="{{safeStatus}}" />
          <button class="primary button" type="submit">Save changes</button>
        </form>
      </section>
    </main>
    """;

    return Results.Content(Page("Northwind Manufacturing", body, email), "text/html");
}).RequireAuthorization();

app.MapPost("/customers/42", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync(context.RequestAborted);
    var value = form["status"].ToString().Trim();
    if (!string.IsNullOrWhiteSpace(value))
    {
        customerStatus = value;
        Console.WriteLine($"CUSTOMER_STATUS_UPDATED user={context.User.FindFirstValue(ClaimTypes.Email)} value={value}");
    }
    return Results.Redirect("/customers/42");
}).RequireAuthorization();

app.MapGet("/denied", () => Results.StatusCode(StatusCodes.Status403Forbidden));

app.MapGet("/_authorize", (HttpContext context) =>
{
    var redirectUri = context.Request.Query["redirect_uri"].ToString();
    var state = context.Request.Query["state"].ToString();
    return Results.Redirect($"{redirectUri}?code=test-code&state={Uri.EscapeDataString(state)}");
});

app.MapPost("/_token", () => Results.Json(new
{
    access_token = "test-access-token",
    token_type = "Bearer",
    expires_in = 3600,
}));

app.MapGet("/_userinfo", (HttpContext context) =>
{
    if (context.Request.Headers.Authorization !=
        new AuthenticationHeaderValue("Bearer", "test-access-token").ToString())
    {
        return Results.Unauthorized();
    }

    var isEmployee = Environment.GetEnvironmentVariable("OAUTH_TEST_USER") == "employee";
    return Results.Json(new
    {
        sub = isEmployee ? "employee-provider-subject" : "external-provider-subject",
        email = isEmployee ? "employee@corp.invalid" : "external.user@example.net",
        hd = isEmployee ? "corp.invalid" : "example.net",
    });
});

app.Run();

static string Page(string title, string body, string? signedInEmail)
{
    var account = signedInEmail is null
        ? ""
        : $"<div class=\"account\">{HtmlEncoder.Default.Encode(signedInEmail)}</div>";

    return $$"""
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1" />
      <title>{{HtmlEncoder.Default.Encode(title)}} — Customer Operations</title>
      <style>
        :root { font-family: Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; color: #172033; background: #f4f6fa; }
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; }
        header { height: 68px; background: #102a43; color: white; display: flex; align-items: center; justify-content: space-between; padding: 0 42px; }
        header .logo { font-weight: 700; letter-spacing: .2px; }
        .account { font-size: 14px; opacity: .95; }
        .auth-card { width: 430px; margin: 110px auto; background: white; border: 1px solid #d9e2ec; border-radius: 12px; padding: 36px; box-shadow: 0 12px 35px rgba(16,42,67,.10); }
        .brand { color: #486581; font-weight: 650; margin-bottom: 28px; }
        h1 { margin: 0 0 8px; font-size: 30px; }
        h2 { margin: 0 0 20px; font-size: 19px; }
        .subtle { color: #627d98; margin: 0 0 28px; }
        .primary { display: inline-block; border: 0; border-radius: 7px; background: #1463ff; color: white; text-decoration: none; font-weight: 650; padding: 12px 18px; cursor: pointer; }
        .footer { margin: 30px 0 0; color: #829ab1; font-size: 13px; }
        .content { max-width: 1050px; margin: 42px auto; padding: 0 24px 60px; }
        .breadcrumbs { color: #627d98; font-size: 14px; margin-bottom: 18px; }
        .title-row { display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 26px; }
        .badge { background: #e6f6ec; color: #137333; border-radius: 999px; padding: 7px 12px; font-weight: 650; }
        .panel { background: white; border: 1px solid #d9e2ec; border-radius: 10px; padding: 26px; margin-bottom: 22px; }
        dl { margin: 0; }
        dl div { display: grid; grid-template-columns: 220px 1fr; padding: 12px 0; border-top: 1px solid #edf2f7; }
        dl div:first-child { border-top: 0; }
        dt { color: #627d98; }
        dd { margin: 0; font-weight: 520; }
        form { display: flex; align-items: end; gap: 12px; }
        label { display: block; font-size: 14px; color: #486581; margin-bottom: 7px; }
        input { min-width: 360px; border: 1px solid #bcccdc; border-radius: 7px; padding: 11px 12px; font: inherit; }
        .button { padding: 11px 18px; }
      </style>
    </head>
    <body>
      <header><div class="logo">Customer Operations</div>{{account}}</header>
      {{body}}
    </body>
    </html>
    """;
}
