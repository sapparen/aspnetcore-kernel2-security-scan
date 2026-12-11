using Microsoft.AspNetCore.Mvc.RazorPages;

namespace RazorReflectedPrn.Pages;

public sealed class ReflectQuotedModel : PageModel
{
    public string Instance { get; private set; } = "unknown";
    public string Identity { get; private set; } = "anonymous";
    public string Role { get; private set; } = "anonymous";
    public string Payload { get; private set; } = "safe";

    public void OnGet()
    {
        Instance = Environment.GetEnvironmentVariable("PRN_INSTANCE") ?? "unknown";
        var adminToken = Environment.GetEnvironmentVariable("PRN_ADMIN_COOKIE") ?? $"{Instance}-admin-cookie";
        if (Request.Cookies["prn-session"] == adminToken)
        {
            Identity = $"alice-{Instance}@test.com";
            Role = "administrator";
        }

        Payload = Request.Query["payload"].ToString();
        if (string.IsNullOrEmpty(Payload))
        {
            Payload = "safe";
        }
    }
}
