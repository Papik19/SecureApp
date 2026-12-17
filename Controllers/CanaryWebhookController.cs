using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SecureApp.Security;

namespace SecureApp.Controllers;

[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("api/canary/webhook/{key}")]
public class CanaryWebhookController : Controller
{
    private const int MaxBodyBytes = 64 * 1024;

    private readonly CanaryService _canary;
    private readonly SecurityEventLogger _events;

    public CanaryWebhookController(CanaryService canary, SecurityEventLogger events)
    {
        _canary = canary;
        _events = events;
    }

    [HttpPost]
    public async Task<IActionResult> Receive(string key)
    {
        if (!_canary.IsValidWebhookKey(key)) return NotFound();
        if (Request.ContentLength > MaxBodyBytes) return StatusCode(StatusCodes.Status413PayloadTooLarge);

        string body;
        using (var reader = new StreamReader(Request.Body))
            body = await reader.ReadToEndAsync();
        if (body.Length > MaxBodyBytes) return StatusCode(StatusCodes.Status413PayloadTooLarge);

        string memo = "", tokenType = "", srcIp = "", time = "", channel = "", userAgent = "";
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            memo = Get(root, "memo");
            tokenType = Get(root, "token_type");
            srcIp = Get(root, "src_ip");
            time = Get(root, "time");
            channel = Get(root, "channel");
            if (root.TryGetProperty("additional_data", out var extra) && extra.ValueKind == JsonValueKind.Object)
            {
                if (srcIp == "") srcIp = Get(extra, "src_ip");
                userAgent = Get(extra, "useragent");
            }
        }
        catch (JsonException)
        {
            memo = "(nieprawidłowy JSON)";
        }

        var details = $"Canarytokens: \"{memo}\" | typ: {tokenType} | kanał: {channel} | źródło: {srcIp} | czas: {time}";
        await _events.LogAsync(SecurityEventTypes.CanaryWebhook, null, srcIp, userAgent, details);
        await _events.RaiseAlertAsync("CANARY", $"CANARY:{memo}:{time}",
            $"Uruchomiono honeytoken \"{memo}\" ({tokenType}) z adresu {srcIp}.", TimeSpan.FromMinutes(1));

        return Ok(new { status = "received" });
    }

    private static string Get(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null
            ? (value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : value.ToString())
            : "";
}