using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Google;
using Microsoft.AspNetCore.Authentication.OAuth;

var origin = Environment.GetEnvironmentVariable("APP_ORIGIN")
    ?? "http://127.0.0.1:5200";
var providerUser = Environment.GetEnvironmentVariable("PROVIDER_USER")
    ?? "external";
var rejectionAction = Environment.GetEnvironmentVariable("REJECTION_ACTION")
    ?? "fail";
var tokenMode = Environment.GetEnvironmentVariable("TOKEN_MODE")
    ?? "valid";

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
        options.DefaultChallengeScheme = GoogleDefaults.AuthenticationScheme;
    })
    .AddCookie(options =>
    {
        options.Cookie.Name = "ConcreteGoogle.Session";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy = CookieSecurePolicy.None;
        options.LoginPath = "/login";
    })
    .AddGoogle(options =>
    {
        options.ClientId = "isolated-google-client";
        options.ClientSecret = "isolated-google-secret";
        options.CallbackPath = "/signin-google";
        options.AuthorizationEndpoint = $"{origin}/provider/authorize";
        options.TokenEndpoint = $"{origin}/provider/token";
        options.UserInformationEndpoint = $"{origin}/provider/userinfo";
        options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.CorrelationCookie.Name = "ConcreteGoogle.Correlation.";
        options.CorrelationCookie.SameSite = SameSiteMode.Lax;
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.None;
        options.SaveTokens = false;

        options.Events = new OAuthEvents
        {
            OnCreatingTicket = context =>
            {
                var email = context.User.TryGetProperty("email", out var emailElement)
                    ? emailElement.GetString() ?? "unknown"
                    : "missing";
                var hostedDomain = context.User.TryGetProperty("hd", out var hdElement)
                    ? hdElement.GetString()
                    : null;

                if (string.Equals(hostedDomain, "corp.invalid", StringComparison.Ordinal))
                {
                    Console.WriteLine($"CREATING_TICKET_ALLOW email={email} hd={hostedDomain}");
                    return Task.CompletedTask;
                }

                if (string.Equals(rejectionAction, "throw", StringComparison.Ordinal))
                {
                    Console.WriteLine($"CREATING_TICKET_REJECT action=THROW email={email} hd={hostedDomain}");
                    throw new InvalidOperationException("External Google identity rejected by tenant admission policy.");
                }

                context.Fail("External Google identity rejected by tenant admission policy.");
                var failureRecorded = context.Result?.Failure is not null;
                Console.WriteLine(
                    $"CREATING_TICKET_REJECT action=FAIL email={email} hd={hostedDomain} result_failure_present={failureRecorded}");
                return Task.CompletedTask;
            },
            OnTicketReceived = context =>
            {
                var email = context.Principal?.FindFirstValue(ClaimTypes.Email) ?? "unknown";
                Console.WriteLine($"TICKET_RECEIVED email={email}");
                return Task.CompletedTask;
            },
            OnRemoteFailure = async context =>
            {
                Console.WriteLine(
                    $"REMOTE_FAILURE type={context.Failure?.GetType().Name ?? "unknown"} message={context.Failure?.Message ?? "none"}");
                context.HandleResponse();
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await context.Response.WriteAsync("remote authentication failed");
            },
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

Console.WriteLine(
    $"BOOT origin={origin} provider_user={providerUser} rejection_action={rejectionAction} token_mode={tokenMode}");

app.MapGet("/health", () => Results.Text("ok"));

app.MapGet("/login", (HttpContext context) =>
{
    var returnUrl = context.Request.Query["returnUrl"].ToString();
    if (string.IsNullOrWhiteSpace(returnUrl) || !returnUrl.StartsWith('/'))
    {
        returnUrl = "/protected";
    }

    return Results.Challenge(
        new AuthenticationProperties { RedirectUri = returnUrl },
        new[] { GoogleDefaults.AuthenticationScheme });
});

app.MapGet("/protected", (HttpContext context) =>
{
    var email = context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown";
    var subject = context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "unknown";
    return Results.Json(new
    {
        protectedResource = true,
        subject,
        email,
        authenticationType = context.User.Identity?.AuthenticationType,
    });
}).RequireAuthorization();

app.MapGet("/provider/authorize", (HttpContext context) =>
{
    var redirectUri = context.Request.Query["redirect_uri"].ToString();
    var state = context.Request.Query["state"].ToString();
    if (string.IsNullOrWhiteSpace(redirectUri) || string.IsNullOrWhiteSpace(state))
    {
        return Results.BadRequest("redirect_uri and state are required");
    }

    var code = string.Equals(tokenMode, "valid", StringComparison.Ordinal)
        ? "valid-code"
        : "invalid-code";
    Console.WriteLine($"PROVIDER_AUTHORIZE code={code}");
    return Results.Redirect(
        $"{redirectUri}?code={Uri.EscapeDataString(code)}&state={Uri.EscapeDataString(state)}");
});

app.MapPost("/provider/token", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync(context.RequestAborted);
    var code = form["code"].ToString();
    if (!string.Equals(code, "valid-code", StringComparison.Ordinal))
    {
        Console.WriteLine($"TOKEN_REJECT code={code}");
        return Results.Json(
            new { error = "invalid_grant", error_description = "invalid isolated test code" },
            statusCode: StatusCodes.Status400BadRequest);
    }

    Console.WriteLine($"TOKEN_ACCEPT code={code}");
    return Results.Json(new
    {
        access_token = "isolated-google-access-token",
        token_type = "Bearer",
        expires_in = 3600,
    });
});

app.MapGet("/provider/userinfo", (HttpContext context) =>
{
    if (!string.Equals(
            context.Request.Headers.Authorization.ToString(),
            "Bearer isolated-google-access-token",
            StringComparison.Ordinal))
    {
        Console.WriteLine("USERINFO_REJECT invalid_bearer");
        return Results.Unauthorized();
    }

    var employee = string.Equals(providerUser, "employee", StringComparison.Ordinal);
    var email = employee ? "employee@corp.invalid" : "external.user@example.net";
    var hostedDomain = employee ? "corp.invalid" : "example.net";
    Console.WriteLine($"USERINFO_ACCEPT email={email} hd={hostedDomain}");
    return Results.Json(new
    {
        id = employee ? "google-employee-id" : "google-external-id",
        sub = employee ? "google-employee-subject" : "google-external-subject",
        name = employee ? "Approved Employee" : "External User",
        given_name = employee ? "Approved" : "External",
        family_name = employee ? "Employee" : "User",
        email,
        verified_email = true,
        hd = hostedDomain,
    });
});

app.Run();
