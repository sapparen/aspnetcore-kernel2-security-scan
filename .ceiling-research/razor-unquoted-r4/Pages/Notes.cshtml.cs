using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using RazorUnquotedR4.Models;

namespace RazorUnquotedR4.Pages;

public sealed class NotesModel : PageModel
{
    public string Role { get; private set; } = "anonymous";
    public string Identity { get; private set; } = "anonymous";
    public string Instance { get; private set; } = "unknown";
    public string Note => NoteStore.SharedNote;

    private string AdminToken => Environment.GetEnvironmentVariable("R4_ADMIN_COOKIE") ?? $"{Instance}-admin-cookie";
    private string UserToken => Environment.GetEnvironmentVariable("R4_USER_COOKIE") ?? $"{Instance}-user-cookie";

    public void OnGet() => ResolveIdentity();

    public IActionResult OnPost([FromForm] string note)
    {
        ResolveIdentity();
        if (Role != "user")
        {
            return Forbid();
        }

        NoteStore.SharedNote = note;
        return RedirectToPage();
    }

    private void ResolveIdentity()
    {
        Instance = Environment.GetEnvironmentVariable("R4_INSTANCE") ?? "unknown";
        var token = Request.Cookies["r4-session"];
        if (token == AdminToken)
        {
            Role = "admin";
            Identity = $"alice-{Instance}@test.com";
        }
        else if (token == UserToken)
        {
            Role = "user";
            Identity = $"robert-{Instance}@test.com";
        }
    }
}
