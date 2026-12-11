using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
});
builder.Services.AddSingleton<TenantState>();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = $"RdgAsParametersPrn.{Environment.GetEnvironmentVariable("INSTANCE_ID")}.Session";
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.Cookie.SecurePolicy = CookieSecurePolicy.None;
        o.LoginPath = "/";
    });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();

// The relying party validates its own signed tenant state and a separately signed
// external-identity assertion before it derives the trusted tenant header.
app.Use(async (context, next) =>
{
    if (context.Request.Path == "/sso/callback")
    {
        var store = context.RequestServices.GetRequiredService<TenantState>();
        var stateToken = context.Request.Query["state"].ToString();
        var assertionToken = context.Request.Query["assertion"].ToString();

        if (!store.TryValidateState(stateToken, out var trustedTenant, out var nonce) ||
            !store.TryValidateAssertion(assertionToken, stateToken, nonce, out var externalEmail))
        {
            Console.WriteLine($"FEDERATED_EDGE_REJECT mode={BuildMode()} instance={store.InstanceId}");
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsync("Invalid signed state or external identity assertion.");
            return;
        }

        // Caller input cannot set the trusted source; the relying party overwrites it.
        context.Request.Headers["X-Trusted-Tenant"] = trustedTenant;
        context.Items["trusted_tenant"] = trustedTenant;
        context.Items["external_email"] = externalEmail;
        Console.WriteLine(
            $"FEDERATED_EDGE_ACCEPT mode={BuildMode()} instance={store.InstanceId} " +
            $"trusted={trustedTenant} client={context.Request.Headers["X-Client-Tenant"]} " +
            $"email={externalEmail}");
    }

    await next();
});

app.UseAuthorization();

app.MapGet("/", (TenantState store) => Results.Content($$"""
<!doctype html>
<html><head><meta charset="utf-8"><title>External Operations Portal</title>
<style>
body{font-family:system-ui;margin:3rem;color:#172033}main{max-width:62rem}.none{color:#7f1d1d;font-weight:700}
code{background:#eef2f7;padding:.25rem .45rem;border-radius:.25rem}a{display:inline-block;margin-top:1rem;padding:.65rem 1rem;background:#1d4ed8;color:white;text-decoration:none;border-radius:.35rem}
</style></head><body><main>
<h1>External Operations Portal</h1>
<p>Application session: <span id="session" class="none">None</span></p>
<p>Application account: <span id="account" class="none">Not established</span></p>
<p>Available partner workspace: <code id="available-tenant">{{HtmlEncoder.Default.Encode(store.AttackerTenant)}}</code></p>
<a id="external-signin" href="/sso/start/{{HtmlEncoder.Default.Encode(store.AttackerTenant)}}">Continue with external identity</a>
</main></body></html>
""", "text/html"));

app.MapGet("/health", (TenantState store) => Results.Json(new
{
    mode = BuildMode(),
    store.InstanceId,
    pid = Environment.ProcessId,
    store.AttackerTenant,
    store.VictimTenant,
    victimMode = store.Records[store.VictimTenant].SecurityMode,
    victimKeyCount = store.Records[store.VictimTenant].AdminKeys.Count,
}));

// Only a public partner-workspace state is issued. A platform state is unavailable.
app.MapGet("/sso/start/{tenant}", (string tenant, HttpContext context, TenantState store) =>
{
    if (!string.Equals(tenant, store.AttackerTenant, StringComparison.Ordinal))
    {
        Console.WriteLine($"SSO_START_DENY mode={BuildMode()} instance={store.InstanceId} tenant={tenant}");
        return Results.NotFound();
    }

    var (state, nonce) = store.CreateState(tenant);
    var callback = $"{context.Request.Scheme}://{context.Request.Host}/sso/callback";
    var authorize = QueryString.Create(new Dictionary<string, string?>
    {
        ["client_id"] = store.ClientId,
        ["return_uri"] = callback,
        ["state"] = state,
        ["nonce"] = nonce,
    });
    var location = $"{store.IdpBase}/authorize{authorize}";
    Console.WriteLine($"SSO_START mode={BuildMode()} instance={store.InstanceId} tenant={tenant} client={store.ClientId}");
    return Results.Redirect(location);
});

// Public callback: no target-application account, cookie, role or tenant privilege exists
// before this request. The external identity belongs to a separate provider authority.
app.MapGet("/sso/callback", async (
    [AsParameters] TenantArguments args,
    string state,
    string assertion,
    HttpContext context,
    TenantState store) =>
{
    var trustedTenant = context.Items["trusted_tenant"] as string;
    var externalEmail = context.Items["external_email"] as string;
    if (trustedTenant is null || externalEmail is null)
    {
        return Results.Unauthorized();
    }

    if (!store.Records.ContainsKey(args.TenantId))
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var claims = new[]
    {
        new Claim(ClaimTypes.NameIdentifier, $"external-{store.InstanceId}"),
        new Claim(ClaimTypes.Email, externalEmail),
        new Claim("tenant", args.TenantId),
        new Claim("role", "operations-operator"),
        new Claim("session_kind", "federated-sso"),
    };
    await context.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme)));

    Console.WriteLine(
        $"SSO_SESSION_ISSUED mode={BuildMode()} instance={store.InstanceId} " +
        $"trusted={trustedTenant} client={context.Request.Headers["X-Client-Tenant"]} " +
        $"bound={args.TenantId} email={externalEmail}");
    return Results.Redirect("/console");
});

app.MapGet("/console", (HttpContext context, TenantState store) =>
{
    var role = context.User.FindFirstValue("role");
    if (role != "operations-operator" && role != "persistent-service-key")
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var tenant = context.User.FindFirstValue("tenant");
    if (tenant is null || !store.Records.TryGetValue(tenant, out var record))
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    return Results.Content(ConsoleView(
        store,
        record,
        context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown",
        context.User.FindFirstValue("session_kind") ?? "unknown",
        null), "text/html");
}).RequireAuthorization();

app.MapPost("/admin/key", (HttpContext context, TenantState store) =>
{
    var tenant = context.User.FindFirstValue("tenant");
    if (!string.Equals(tenant, store.VictimTenant, StringComparison.Ordinal))
    {
        Console.WriteLine($"ADMIN_KEY_DENY mode={BuildMode()} instance={store.InstanceId} tenant={tenant}");
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var key = $"{store.InstanceId}-admin-{Guid.NewGuid():N}";
    store.Records[store.VictimTenant].AdminKeys[key] = true;
    Console.WriteLine($"ADMIN_KEY_CREATED mode={BuildMode()} instance={store.InstanceId} tenant={tenant} key={key}");
    return Results.Content(ConsoleView(
        store,
        store.Records[store.VictimTenant],
        context.User.FindFirstValue(ClaimTypes.Email) ?? "unknown",
        context.User.FindFirstValue("session_kind") ?? "unknown",
        key), "text/html");
}).RequireAuthorization();

app.MapGet("/api-login", async (string? key, HttpContext context, TenantState store) =>
{
    if (key is null || !store.Records[store.VictimTenant].AdminKeys.ContainsKey(key))
    {
        Console.WriteLine($"API_LOGIN_DENY mode={BuildMode()} instance={store.InstanceId} key={key ?? "missing"}");
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var claims = new[]
    {
        new Claim(ClaimTypes.NameIdentifier, $"service-key-{store.InstanceId}"),
        new Claim(ClaimTypes.Email, $"service-key-admin@{store.InstanceId}.invalid"),
        new Claim("tenant", store.VictimTenant),
        new Claim("role", "persistent-service-key"),
        new Claim("session_kind", "persistent-service-key"),
    };
    await context.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme)));
    Console.WriteLine($"API_LOGIN_SUCCESS mode={BuildMode()} instance={store.InstanceId} tenant={store.VictimTenant} key={key}");
    return Results.Redirect("/console");
});

app.MapPost("/admin/mode", async (HttpContext context, TenantState store) =>
{
    var tenant = context.User.FindFirstValue("tenant");
    if (!string.Equals(tenant, store.VictimTenant, StringComparison.Ordinal) ||
        context.User.FindFirstValue("role") != "persistent-service-key")
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var form = await context.Request.ReadFormAsync();
    var record = store.Records[store.VictimTenant];
    if (!string.Equals(form["csrf"], record.CsrfToken, StringComparison.Ordinal))
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var mode = form["mode"].ToString().Trim();
    if (string.IsNullOrWhiteSpace(mode))
    {
        return Results.BadRequest();
    }

    record.SecurityMode = mode;
    Console.WriteLine(
        $"SECURITY_MODE_CHANGED mode={BuildMode()} instance={store.InstanceId} " +
        $"tenant={tenant} session=persistent-service-key value={mode}");
    return Results.Redirect("/console");
}).RequireAuthorization();

await app.RunAsync();

static string ConsoleView(TenantState store, TenantRecord record, string email, string session, string? createdKey)
{
    var key = HtmlEncoder.Default.Encode(createdKey ?? "Not created");
    return $$"""
<!doctype html>
<html><head><meta charset="utf-8"><title>External Operations Console</title>
<style>
body{font-family:system-ui;margin:3rem;color:#172033}main{max-width:62rem}.allowed{color:#166534;font-weight:700}
code{background:#eef2f7;padding:.25rem .45rem;border-radius:.25rem;word-break:break-all}form{margin-top:1.4rem;padding:1rem;background:#f7f9fc}input,button{padding:.6rem;margin:.35rem}
</style></head><body><main>
<h1>External Operations Console</h1>
<p>Instance: <strong id="instance">{{HtmlEncoder.Default.Encode(store.InstanceId)}}</strong></p>
<p>External identity: <strong id="email">{{HtmlEncoder.Default.Encode(email)}}</strong></p>
<p>Tenant: <strong id="tenant">{{HtmlEncoder.Default.Encode(record.TenantId)}}</strong></p>
<p>Session: <strong id="session">{{HtmlEncoder.Default.Encode(session)}}</strong></p>
<p>Tenant operations access: <span class="allowed">Granted</span></p>
<p>Recovery master token: <code id="secret">{{HtmlEncoder.Default.Encode(record.RecoveryMasterToken)}}</code></p>
<p>Security mode: <code id="current-mode">{{HtmlEncoder.Default.Encode(record.SecurityMode)}}</code></p>
<p>Persistent administrator key: <code id="created-key">{{key}}</code></p>
<form method="post" action="/admin/key"><button id="create-key" type="submit">Create persistent administrator key</button></form>
<form method="post" action="/admin/mode">
<input type="hidden" name="csrf" value="{{HtmlEncoder.Default.Encode(record.CsrfToken)}}">
<input id="mode" name="mode" value="{{HtmlEncoder.Default.Encode(record.SecurityMode)}}">
<button id="apply" type="submit">Apply security mode</button>
</form>
</main></body></html>
""";
}

static string BuildMode()
{
#if RDG_ENABLED
    return "generated";
#else
    return "runtime";
#endif
}

public readonly record struct TenantArguments(
    [property: FromHeader(Name = "X-Client-Tenant")]
    [FromHeader(Name = "X-Trusted-Tenant")]
    string TenantId);

sealed class TenantState
{
    private readonly byte[] _stateKey;
    private readonly RSA _providerPublicKey;

    public string InstanceId { get; } = Required("INSTANCE_ID");
    public string IdpBase { get; } = Required("IDP_BASE").TrimEnd('/');
    public string ClientId => $"rdg-{InstanceId}";
    public string AttackerTenant => $"attacker-{InstanceId}";
    public string VictimTenant => $"platform-{InstanceId}";
    public Dictionary<string, TenantRecord> Records { get; }

    public TenantState()
    {
        _stateKey = Convert.FromBase64String(Required("STATE_KEY_BASE64"));
        _providerPublicKey = RSA.Create();
        _providerPublicKey.ImportFromPem(File.ReadAllText(Required("IDP_PUBLIC_KEY")));
        Records = new()
        {
            [AttackerTenant] = new TenantRecord(
                AttackerTenant,
                $"Partner {InstanceId}",
                $"partner-{InstanceId}-low-value",
                $"partner-{InstanceId}-recovery-controls",
                $"partner-{InstanceId}-csrf"),
            [VictimTenant] = new TenantRecord(
                VictimTenant,
                $"Platform {InstanceId}",
                $"{InstanceId}-platform-recovery-master",
                "recovery-controls-enforced",
                $"platform-{InstanceId}-csrf"),
        };
    }

    public (string Token, string Nonce) CreateState(string tenant)
    {
        var nonce = Guid.NewGuid().ToString("N");
        var payload = $"state|{InstanceId}|{tenant}|{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}|{nonce}";
        var payloadBytes = Encoding.UTF8.GetBytes(payload);
        var signature = HMACSHA256.HashData(_stateKey, payloadBytes);
        return ($"{B64(payloadBytes)}.{B64(signature)}", nonce);
    }

    public bool TryValidateState(string token, out string tenant, out string nonce)
    {
        tenant = string.Empty;
        nonce = string.Empty;
        try
        {
            var parts = token.Split('.');
            if (parts.Length != 2) return false;
            var payloadBytes = FromB64(parts[0]);
            var provided = FromB64(parts[1]);
            var expected = HMACSHA256.HashData(_stateKey, payloadBytes);
            if (!CryptographicOperations.FixedTimeEquals(expected, provided)) return false;
            var values = Encoding.UTF8.GetString(payloadBytes).Split('|');
            if (values.Length != 5 || values[0] != "state" || values[1] != InstanceId) return false;
            if (!long.TryParse(values[3], out var issued) ||
                Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - issued) > 600) return false;
            tenant = values[2];
            nonce = values[4];
            return string.Equals(tenant, AttackerTenant, StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    public bool TryValidateAssertion(
        string token,
        string expectedState,
        string expectedNonce,
        out string email)
    {
        email = string.Empty;
        try
        {
            var parts = token.Split('.');
            if (parts.Length != 2) return false;
            var payloadBytes = FromB64(parts[0]);
            var signature = FromB64(parts[1]);
            if (!_providerPublicKey.VerifyData(
                    payloadBytes,
                    signature,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pss)) return false;
            var values = Encoding.UTF8.GetString(payloadBytes).Split('\n');
            if (values.Length != 6 || values[0] != "assertion") return false;
            if (!string.Equals(values[2], ClientId, StringComparison.Ordinal) ||
                !string.Equals(values[4], expectedNonce, StringComparison.Ordinal) ||
                !string.Equals(values[5], expectedState, StringComparison.Ordinal)) return false;
            if (!long.TryParse(values[3], out var issued) ||
                Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - issued) > 600) return false;
            email = values[1];
            return string.Equals(email, "external.user@outside.invalid", StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    private static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException($"Missing {name}");

    private static string B64(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] FromB64(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        s = s.PadRight(s.Length + ((4 - s.Length % 4) % 4), '=');
        return Convert.FromBase64String(s);
    }
}

sealed class TenantRecord(
    string tenantId,
    string displayName,
    string recoveryMasterToken,
    string securityMode,
    string csrfToken)
{
    public string TenantId { get; } = tenantId;
    public string DisplayName { get; } = displayName;
    public string RecoveryMasterToken { get; } = recoveryMasterToken;
    public string CsrfToken { get; } = csrfToken;
    public ConcurrentDictionary<string, bool> AdminKeys { get; } = new();
    public string SecurityMode { get; set; } = securityMode;
}
