using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OAuth;

const string origin = "http://127.0.0.1:5100";
var uploadRoot = Environment.GetEnvironmentVariable("UPLOAD_ROOT")
    ?? Path.Combine(Path.GetTempPath(), "oauth-upload-uplift");
Directory.CreateDirectory(uploadRoot);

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
        options.Cookie.Name = "UploadPortal.Session";
        options.LoginPath = "/signin";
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
        options.CorrelationCookie.Name = "UploadPortal.Correlation";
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

                var subject = user.RootElement.GetProperty("sub").GetString() ?? "unknown-subject";
                var email = user.RootElement.GetProperty("email").GetString() ?? "unknown";
                var hostedDomain = user.RootElement.TryGetProperty("hd", out var hd)
                    ? hd.GetString()
                    : null;

                context.Identity?.AddClaim(new Claim(ClaimTypes.NameIdentifier, subject));
                context.Identity?.AddClaim(new Claim(ClaimTypes.Email, email));

                if (string.Equals(hostedDomain, "corp.invalid", StringComparison.Ordinal))
                {
                    Console.WriteLine($"ON_CREATING_TICKET email={email} hd={hostedDomain} action=ALLOW");
                    return;
                }

                Console.WriteLine($"ON_CREATING_TICKET email={email} hd={hostedDomain} action=REJECT");
                context.Fail("External account rejected by tenant admission policy.");
            },
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok"));
app.MapGet("/signin", () => Results.Content("<a href='/login?returnUrl=%2Fvolume'>Continue with SSO</a>", "text/html"));
app.MapGet("/login", (HttpContext context) =>
{
    var returnUrl = context.Request.Query["returnUrl"].ToString();
    if (string.IsNullOrWhiteSpace(returnUrl) || !returnUrl.StartsWith('/'))
    {
        returnUrl = "/volume";
    }
    return Results.Challenge(new AuthenticationProperties { RedirectUri = returnUrl }, ["TestOAuth"]);
});

app.MapGet("/volume", (HttpContext context) =>
{
    long total = Directory.Exists(uploadRoot)
        ? Directory.EnumerateFiles(uploadRoot, "*", SearchOption.AllDirectories)
            .Sum(path => new FileInfo(path).Length)
        : 0;
    var email = context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown";
    return Results.Json(new { email, totalBytes = total, uploadRoot });
}).RequireAuthorization();

app.MapPost("/upload", async (HttpContext context) =>
{
    var uploadId = context.Request.Query["uploadId"].ToString();
    var chunk = context.Request.Query["chunk"].ToString();
    if (string.IsNullOrWhiteSpace(uploadId) || string.IsNullOrWhiteSpace(chunk))
    {
        return Results.BadRequest("uploadId and chunk are required");
    }

    var safeUploadId = string.Concat(uploadId.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_'));
    var safeChunk = string.Concat(chunk.Where(char.IsDigit));
    if (safeUploadId.Length == 0 || safeChunk.Length == 0)
    {
        return Results.BadRequest("invalid upload coordinates");
    }

    var directory = Path.Combine(uploadRoot, safeUploadId);
    var path = Path.Combine(directory, $"chunk_{safeChunk}");
    try
    {
        Directory.CreateDirectory(directory);
        await using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        await context.Request.Body.CopyToAsync(stream, context.RequestAborted);
        await stream.FlushAsync(context.RequestAborted);
        var length = new FileInfo(path).Length;
        var email = context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown";
        Console.WriteLine($"UPLOAD_CHUNK_WRITTEN user={email} upload={safeUploadId} chunk={safeChunk} bytes={length}");
        return Results.Json(new { written = length, uploadId = safeUploadId, chunk = safeChunk });
    }
    catch (IOException ex)
    {
        var email = context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown";
        Console.WriteLine($"UPLOAD_FAILED user={email} upload={safeUploadId} chunk={safeChunk} error={ex.GetType().Name}:{ex.Message}");
        return Results.Text("insufficient storage", statusCode: 507);
    }
}).RequireAuthorization();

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
