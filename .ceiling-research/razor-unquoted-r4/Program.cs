using RazorUnquotedR4.Models;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRazorPages();

var app = builder.Build();

var instance = Environment.GetEnvironmentVariable("R4_INSTANCE") ?? "unknown";
var adminCookieToken = Environment.GetEnvironmentVariable("R4_ADMIN_COOKIE") ?? $"{instance}-admin-cookie";
var userCookieToken = Environment.GetEnvironmentVariable("R4_USER_COOKIE") ?? $"{instance}-user-cookie";
var initialSecret = Environment.GetEnvironmentVariable("R4_INITIAL_SECRET") ?? $"admin-api-key={instance}-initial";
var rotatedSecret = Environment.GetEnvironmentVariable("R4_ROTATED_SECRET") ?? $"admin-api-key={instance}-rotated";
var adminApiKey = initialSecret;

bool IsAdmin(HttpContext context) => context.Request.Cookies["r4-session"] == adminCookieToken;
bool IsUser(HttpContext context) => context.Request.Cookies["r4-session"] == userCookieToken;

app.MapGet("/health", () => Results.Text($"healthy:{instance}"));

app.MapGet("/login", (HttpContext context, string role) =>
{
    var token = role == "admin" ? adminCookieToken : userCookieToken;
    var identity = role == "admin" ? $"alice-{instance}@test.com" : $"robert-{instance}@test.com";
    context.Response.Cookies.Append("r4-session", token, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Lax,
    });
    return Results.Text($"Signed in as {identity} ({role}) on {instance}");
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

app.MapGet("/state", (HttpContext context) => Results.Json(new
{
    instance,
    isAdmin = IsAdmin(context),
    isUser = IsUser(context),
    adminApiKey,
    note = NoteStore.SharedNote,
}));

app.MapRazorPages();
app.Run();
