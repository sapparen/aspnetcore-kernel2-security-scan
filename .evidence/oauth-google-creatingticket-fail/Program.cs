using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Google;

const string origin = "http://127.0.0.1:5200";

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
        options.DefaultChallengeScheme = "GoogleTest";
    })
    .AddCookie(options =>
    {
        options.Cookie.Name = "GoogleOverride.Session";
        options.LoginPath = "/signin";
    })
    .AddGoogle("GoogleTest", options =>
    {
        options.ClientId = "local-google-client";
        options.ClientSecret = "local-google-secret";
        options.CallbackPath = "/signin-google-test";
        options.AuthorizationEndpoint = $"{origin}/_authorize";
        options.TokenEndpoint = $"{origin}/_token";
        options.UserInformationEndpoint = $"{origin}/_userinfo";
        options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.CorrelationCookie.Name = "GoogleOverride.Correlation";
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.None;
        options.CorrelationCookie.SameSite = SameSiteMode.Lax;

        options.Events.OnCreatingTicket = context =>
        {
            var email = context.User.TryGetProperty("email", out var emailElement)
                ? emailElement.GetString() ?? "unknown"
                : "unknown";
            var hostedDomain = context.User.TryGetProperty("hd", out var hdElement)
                ? hdElement.GetString()
                : null;

            if (string.Equals(hostedDomain, "corp.invalid", StringComparison.Ordinal))
            {
                Console.WriteLine($"GOOGLE_CREATING_TICKET email={email} hd={hostedDomain} action=ALLOW");
                return Task.CompletedTask;
            }

            var mode = Environment.GetEnvironmentVariable("OAUTH_POLICY_MODE") ?? "fail";
            if (string.Equals(mode, "throw", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"GOOGLE_CREATING_TICKET email={email} hd={hostedDomain} action=REJECT mode=THROW");
                throw new AuthenticationFailureException("External Google account rejected by tenant admission policy.");
            }

            Console.WriteLine($"GOOGLE_CREATING_TICKET email={email} hd={hostedDomain} action=REJECT mode=FAIL");
            context.Fail("External Google account rejected by tenant admission policy.");
            return Task.CompletedTask;
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();
app.UseExceptionHandler(errorApp =>
{
    errorApp.Run(async context =>
    {
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        await context.Response.WriteAsync("authentication-failure");
    });
});
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Text("ok"));
app.MapGet("/signin", () => Results.Content("<a href='/login?returnUrl=%2Fprotected'>Continue with Google</a>", "text/html"));
app.MapGet("/login", (HttpContext context) =>
{
    var returnUrl = context.Request.Query["returnUrl"].ToString();
    if (string.IsNullOrWhiteSpace(returnUrl) || !returnUrl.StartsWith('/'))
    {
        returnUrl = "/protected";
    }

    return Results.Challenge(
        new AuthenticationProperties { RedirectUri = returnUrl },
        ["GoogleTest"]);
});

app.MapGet("/protected", (HttpContext context) =>
{
    var email = context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown";
    var subject = context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
    return Results.Json(new { email, subject, authenticated = context.User.Identity?.IsAuthenticated == true });
}).RequireAuthorization();

app.MapGet("/_authorize", (HttpContext context) =>
{
    var redirectUri = context.Request.Query["redirect_uri"].ToString();
    var state = context.Request.Query["state"].ToString();
    return Results.Redirect($"{redirectUri}?code=test-google-code&state={Uri.EscapeDataString(state)}");
});

app.MapPost("/_token", () => Results.Json(new
{
    access_token = "test-google-access-token",
    token_type = "Bearer",
    expires_in = 3600,
}));

app.MapGet("/_userinfo", (HttpContext context) =>
{
    if (!string.Equals(
            context.Request.Headers.Authorization,
            "Bearer test-google-access-token",
            StringComparison.Ordinal))
    {
        return Results.Unauthorized();
    }

    var isEmployee = string.Equals(
        Environment.GetEnvironmentVariable("OAUTH_TEST_USER"),
        "employee",
        StringComparison.OrdinalIgnoreCase);

    return Results.Json(new
    {
        sub = isEmployee ? "google-employee-subject" : "google-external-subject",
        name = isEmployee ? "Approved Employee" : "Rejected External User",
        given_name = isEmployee ? "Approved" : "Rejected",
        family_name = isEmployee ? "Employee" : "External",
        profile = "https://example.invalid/profile",
        email = isEmployee ? "employee@corp.invalid" : "external.user@example.net",
        email_verified = true,
        hd = isEmployee ? "corp.invalid" : "example.net",
    });
});

app.Run();
