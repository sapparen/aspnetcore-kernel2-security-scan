using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
});
builder.Services.AddSingleton<ProviderSigner>();
builder.Services.AddAuthentication("ProviderCookie")
    .AddCookie("ProviderCookie", o =>
    {
        o.Cookie.Name = "ExternalIdentity.Provider.Session";
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.Cookie.SecurePolicy = CookieSecurePolicy.None;
        o.LoginPath = "/login";
    });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Json(new
{
    service = "external-identity-provider",
    pid = Environment.ProcessId,
    signing = "RSA-PSS-SHA256",
}));

app.MapGet("/login", (string returnUrl) =>
{
    if (!ProviderSigner.IsSafeProviderReturn(returnUrl))
    {
        return Results.BadRequest("Invalid provider return URL.");
    }

    return Results.Content($$"""
<!doctype html>
<html><head><meta charset="utf-8"><title>External Identity Provider</title>
<style>
body{font-family:system-ui;margin:3rem;color:#172033}main{max-width:56rem}button{padding:.7rem 1rem;background:#1d4ed8;color:white;border:0;border-radius:.35rem}
code{background:#eef2f7;padding:.25rem .45rem;border-radius:.25rem}
</style></head><body><main>
<h1>External Identity Provider</h1>
<p>Account: <code>external.user@outside.invalid</code></p>
<form method="post" action="/login">
<input type="hidden" name="returnUrl" value="{{HtmlEncoder.Default.Encode(returnUrl)}}">
<button id="continue" type="submit">Continue as external.user@outside.invalid</button>
</form>
</main></body></html>
""", "text/html");
});

app.MapPost("/login", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    var returnUrl = form["returnUrl"].ToString();
    if (!ProviderSigner.IsSafeProviderReturn(returnUrl))
    {
        return Results.BadRequest("Invalid provider return URL.");
    }

    var claims = new[]
    {
        new Claim(ClaimTypes.NameIdentifier, "external-provider-user-1"),
        new Claim(ClaimTypes.Email, "external.user@outside.invalid"),
    };
    await context.SignInAsync(
        "ProviderCookie",
        new ClaimsPrincipal(new ClaimsIdentity(claims, "ProviderCookie")));
    Console.WriteLine("PROVIDER_LOGIN email=external.user@outside.invalid");
    return Results.Redirect(returnUrl);
});

app.MapGet("/authorize", (
    string client_id,
    string return_uri,
    string state,
    string nonce,
    HttpContext context,
    ProviderSigner signer) =>
{
    var email = context.User.FindFirstValue(ClaimTypes.Email);
    if (email is null)
    {
        var returnUrl = $"{context.Request.Scheme}://{context.Request.Host}{context.Request.Path}{context.Request.QueryString}";
        return Results.Redirect($"/login?returnUrl={Uri.EscapeDataString(returnUrl)}");
    }

    if (!signer.IsAllowedClientReturn(client_id, return_uri))
    {
        Console.WriteLine($"PROVIDER_AUTHORIZE_REJECT client={client_id} return={return_uri}");
        return Results.BadRequest("Invalid client or callback.");
    }

    var assertion = signer.CreateAssertion(email, client_id, state, nonce);
    var callbackQuery = QueryString.Create(new Dictionary<string, string?>
    {
        ["state"] = state,
        ["assertion"] = assertion,
    });
    Console.WriteLine($"PROVIDER_ASSERTION_ISSUED email={email} client={client_id} return={return_uri}");
    return Results.Redirect($"{return_uri}{callbackQuery}");
});

await app.RunAsync();

sealed class ProviderSigner
{
    private readonly RSA _privateKey;

    public ProviderSigner()
    {
        _privateKey = RSA.Create();
        _privateKey.ImportFromPem(File.ReadAllText(Required("IDP_PRIVATE_KEY")));
    }

    public string CreateAssertion(string email, string clientId, string state, string nonce)
    {
        var payload = string.Join('\n', new[]
        {
            "assertion",
            email,
            clientId,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(),
            nonce,
            state,
        });
        var payloadBytes = Encoding.UTF8.GetBytes(payload);
        var signature = _privateKey.SignData(
            payloadBytes,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);
        return $"{B64(payloadBytes)}.{B64(signature)}";
    }

    public bool IsAllowedClientReturn(string clientId, string returnUri)
    {
        if (!Uri.TryCreate(returnUri, UriKind.Absolute, out var uri) ||
            uri.Scheme != "http" ||
            uri.Host != "127.0.0.1" ||
            uri.AbsolutePath != "/sso/callback")
        {
            return false;
        }

        return clientId switch
        {
            "rdg-alpha" => uri.Port is 6200 or 6400,
            "rdg-beta" => uri.Port is 6300 or 6500,
            _ => false,
        };
    }

    public static bool IsSafeProviderReturn(string returnUrl) =>
        Uri.TryCreate(returnUrl, UriKind.Absolute, out var uri) &&
        uri.Scheme == "http" &&
        uri.Host == "127.0.0.1" &&
        uri.Port == 6000 &&
        uri.AbsolutePath == "/authorize";

    private static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"Missing {name}");

    private static string B64(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
