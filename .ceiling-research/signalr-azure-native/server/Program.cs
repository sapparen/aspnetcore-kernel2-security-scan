using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Azure.SignalR.Management;

const string ConnectionString = "Endpoint=http://127.0.0.1;Port=8888;AccessKey=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGH;Version=1.0;";
const string ProtectedHub = "native-protected";
const string PublicHub = "native-public";

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var app = builder.Build();
var requests = new ConcurrentQueue<NegotiateRecord>();
var signalRBundlePath = Environment.GetEnvironmentVariable("SIGNALR_BUNDLE")
    ?? throw new InvalidOperationException("SIGNALR_BUNDLE is required.");
if (!File.Exists(signalRBundlePath))
{
    throw new FileNotFoundException("Pinned SignalR bundle was not found.", signalRBundlePath);
}

#pragma warning disable CS0618
using var serviceManager = new ServiceManagerBuilder()
    .WithOptions(options => options.ConnectionString = ConnectionString)
    .Build();
#pragma warning restore CS0618

app.MapGet("/", () => Results.Text("<!doctype html><meta charset=\"utf-8\"><title>SignalR Azure native discriminator</title><body>ready</body>", "text/html"));
app.MapGet("/signalr.js", () => Results.File(signalRBundlePath, "application/javascript"));
app.MapGet("/health", () => Results.Json(new { ok = true }));

app.MapPost("/login/{user}", (HttpContext context, string user) =>
{
    context.Response.Cookies.Append("native_session", user, new CookieOptions
    {
        HttpOnly = true,
        Secure = false,
        SameSite = SameSiteMode.Lax,
        Path = "/"
    });
    return Results.Json(new { loggedInAs = user });
});

app.MapPost("/logout", (HttpContext context) =>
{
    context.Response.Cookies.Delete("native_session", new CookieOptions { Path = "/" });
    return Results.Json(new { loggedOut = true });
});

app.MapPost("/reset", () =>
{
    while (requests.TryDequeue(out _))
    {
    }
    return Results.Json(new { reset = true });
});

app.MapGet("/records", () => Results.Json(requests.ToArray()));

app.MapPost("/protected/negotiate", (HttpContext context) =>
    HandleNegotiate(context, ProtectedHub, requireSession: true, requests, serviceManager));

app.MapPost("/public/negotiate", (HttpContext context) =>
    HandleNegotiate(context, PublicHub, requireSession: false, requests, serviceManager));

await app.RunAsync();

static IResult HandleNegotiate(
    HttpContext context,
    string hubName,
    bool requireSession,
    ConcurrentQueue<NegotiateRecord> records,
    IServiceManager serviceManager)
{
    var sessionUser = context.Request.Cookies.TryGetValue("native_session", out var cookieUser)
        ? cookieUser
        : null;
    var authorization = context.Request.Headers.Authorization.FirstOrDefault();
    var incomingToken = ExtractBearer(authorization);
    var incomingTokenUser = DecodeUser(incomingToken);
    var sequence = records.Count + 1;

    if (requireSession && string.IsNullOrWhiteSpace(sessionUser))
    {
        records.Enqueue(new NegotiateRecord(
            sequence,
            context.Request.Path.ToString(),
            sessionUser,
            TokenHash(incomingToken),
            incomingTokenUser,
            null,
            null,
            401));
        return Results.StatusCode(StatusCodes.Status401Unauthorized);
    }

    var issuedUser = string.IsNullOrWhiteSpace(sessionUser) ? null : sessionUser;
    var claims = issuedUser is null
        ? null
        : new List<Claim>
        {
            new("native-user", issuedUser),
            new("native-authority", hubName)
        };
    var issuedToken = serviceManager.GenerateClientAccessToken(
        hubName,
        issuedUser,
        claims,
        TimeSpan.FromMinutes(30));
    var clientEndpoint = serviceManager.GetClientEndpoint(hubName);

    records.Enqueue(new NegotiateRecord(
        sequence,
        context.Request.Path.ToString(),
        sessionUser,
        TokenHash(incomingToken),
        incomingTokenUser,
        issuedUser,
        TokenHash(issuedToken),
        200));

    return Results.Json(new
    {
        url = clientEndpoint,
        accessToken = issuedToken,
        negotiateVersion = 1
    });
}

static string? ExtractBearer(string? header)
{
    const string Prefix = "Bearer ";
    return header is not null && header.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)
        ? header[Prefix.Length..].Trim()
        : null;
}

static string? DecodeUser(string? jwt)
{
    if (string.IsNullOrWhiteSpace(jwt))
    {
        return null;
    }

    try
    {
        var parts = jwt.Split('.');
        if (parts.Length < 2)
        {
            return "non-jwt";
        }
        var payload = parts[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + ((4 - payload.Length % 4) % 4), '=');
        using var document = JsonDocument.Parse(Convert.FromBase64String(payload));
        foreach (var propertyName in new[] { "sub", ClaimTypes.NameIdentifier, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier", "native-user" })
        {
            if (document.RootElement.TryGetProperty(propertyName, out var value))
            {
                return value.ValueKind == JsonValueKind.String ? value.GetString() : value.ToString();
            }
        }
        return null;
    }
    catch
    {
        return "decode-error";
    }
}

static string? TokenHash(string? token)
{
    if (string.IsNullOrWhiteSpace(token))
    {
        return null;
    }
    return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
}

internal sealed record NegotiateRecord(
    int Sequence,
    string Path,
    string? SessionUser,
    string? IncomingTokenSha256,
    string? IncomingTokenUser,
    string? IssuedUser,
    string? IssuedTokenSha256,
    int StatusCode);
