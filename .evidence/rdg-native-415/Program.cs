using System.Collections.Concurrent;
using Microsoft.AspNetCore.Mvc;

var counters = new ConcurrentDictionary<string, int>(StringComparer.Ordinal)
{
    ["jsonFilter"] = 0,
    ["jsonNoFilter"] = 0,
    ["formFilter"] = 0,
};

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
});

var app = builder.Build();

Console.WriteLine($"BOOT mode={BuildMode()}");

app.MapGet("/health", () => Results.Text("ok"));

app.MapGet("/state", () => Results.Json(new
{
    mode = BuildMode(),
    jsonFilter = counters["jsonFilter"],
    jsonNoFilter = counters["jsonNoFilter"],
    formFilter = counters["formFilter"],
}));

app.MapPost("/json-filter/{accountId}", (Guid accountId, Command command) =>
{
    var count = counters.AddOrUpdate("jsonFilter", 1, static (_, current) => current + 1);
    var commandNull = command is null;
    Console.WriteLine(
        $"HANDLER JSON_FILTER mode={BuildMode()} account={accountId} command_null={commandNull} count={count}");
    return Results.Json(new
    {
        handlerRan = true,
        mode = BuildMode(),
        accountId,
        commandNull,
        operation = commandNull ? null : command.Operation,
        count,
    });
})
.AddEndpointFilterFactory(static (_, next) => next);

app.MapPost("/json-no-filter/{accountId}", (Guid accountId, Command command) =>
{
    var count = counters.AddOrUpdate("jsonNoFilter", 1, static (_, current) => current + 1);
    var commandNull = command is null;
    Console.WriteLine(
        $"HANDLER JSON_NO_FILTER mode={BuildMode()} account={accountId} command_null={commandNull} count={count}");
    return Results.Json(new
    {
        handlerRan = true,
        mode = BuildMode(),
        accountId,
        commandNull,
        operation = commandNull ? null : command.Operation,
        count,
    });
});

app.MapPost("/form-filter/{accountId}", (Guid accountId, [FromForm] string note) =>
{
    var count = counters.AddOrUpdate("formFilter", 1, static (_, current) => current + 1);
    var noteNull = note is null;
    Console.WriteLine(
        $"HANDLER FORM_FILTER mode={BuildMode()} account={accountId} note_null={noteNull} count={count}");
    return Results.Json(new
    {
        handlerRan = true,
        mode = BuildMode(),
        accountId,
        noteNull,
        note,
        count,
    });
})
.AddEndpointFilterFactory(static (_, next) => next)
.DisableAntiforgery();

await app.RunAsync();

static string BuildMode()
{
#if RDG_ENABLED
    return "generated";
#else
    return "runtime";
#endif
}

internal sealed record Command(string Operation);
