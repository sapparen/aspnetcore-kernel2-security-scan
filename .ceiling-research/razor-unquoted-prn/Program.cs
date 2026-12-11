var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRazorPages();

var app = builder.Build();

var instance = Environment.GetEnvironmentVariable("PRN_INSTANCE") ?? "unknown";
var adminCookieToken = Environment.GetEnvironmentVariable("PRN_ADMIN_COOKIE") ?? $"{instance}-admin-cookie";
var initialSecret = Environment.GetEnvironmentVariable("PRN_INITIAL_SECRET") ?? $"admin-api-key={instance}-initial";
var rotatedSecret = Environment.GetEnvironmentVariable("PRN_ROTATED_SECRET") ?? $"admin-api-key={instance}-rotated";
var adminApiKey = initialSecret;

bool IsAdmin(HttpContext context) => context.Request.Cookies["prn-session"] == adminCookieToken;

app.MapGet("/health", () => Results.Text($"healthy:{instance}"));

app.MapGet("/login-admin", (HttpContext context) =>
{
    context.Response.Cookies.Append("prn-session", adminCookieToken, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
    });
    return Results.Text($"Signed in as alice-{instance}@test.com (administrator) on {instance}");
});

app.MapGet("/logout", (HttpContext context) =>
{
    context.Response.Cookies.Delete("prn-session");
    return Results.Text("Signed out");
});

app.MapGet("/admin/export", (HttpContext context) =>
    IsAdmin(context)
        ? Results.Text(adminApiKey)
        : Results.Text(
            $"403 Forbidden\nAdministrator export is unavailable on {instance}",
            statusCode: StatusCodes.Status403Forbidden));

app.MapPost("/admin/rotate", (HttpContext context) =>
{
    if (!IsAdmin(context))
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    adminApiKey = rotatedSecret;
    return Results.Text($"rotated:{instance}");
});

app.MapPost("/reset", (HttpContext context) =>
{
    if (!IsAdmin(context))
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    adminApiKey = initialSecret;
    return Results.Text($"reset:{instance}");
});

app.MapGet("/state", (HttpContext context) => Results.Json(new
{
    instance,
    isAdmin = IsAdmin(context),
    adminApiKey,
}));

app.MapRazorPages();
app.Run();
