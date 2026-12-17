using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;

namespace SecureApp.Security;

public class CanaryOptions
{
    public string[] HoneyAccounts { get; set; } = Array.Empty<string>();

    public string AlertUrl { get; set; } = "";

    public string WebhookKey { get; set; } = "";
}

public class CanaryService
{
    private readonly HttpClient _http;
    private readonly CanaryOptions _options;
    private readonly ILogger<CanaryService> _logger;

    public CanaryService(HttpClient http, IOptions<CanaryOptions> options, ILogger<CanaryService> logger)
    {
        _http = http;
        _options = options.Value;
        _logger = logger;
    }

    public IReadOnlyList<string> HoneyAccounts => _options.HoneyAccounts;
    public bool IsConfigured => !string.IsNullOrWhiteSpace(_options.AlertUrl);

    public bool WebhookEnabled => _options.WebhookKey.Length >= 16;

    public bool IsValidWebhookKey(string? key) =>
        WebhookEnabled && key != null &&
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes(_options.WebhookKey));

    public bool IsHoneyAccount(string normalizedLogin) =>
        _options.HoneyAccounts.Any(h => h.Trim().ToUpperInvariant() == normalizedLogin);

    public async Task<bool> TriggerAsync(string login, string? ip, string? userAgent)
    {
        if (!IsConfigured)
        {
            _logger.LogWarning("Użyto konta-pułapki {Login}, ale nie ustawiono Canary:AlertUrl", login);
            return false;
        }

        var separator = _options.AlertUrl.Contains('?') ? "&" : "?";
        var url = _options.AlertUrl + separator +
                  "login=" + Uri.EscapeDataString(login) +
                  "&attacker_ip=" + Uri.EscapeDataString(ip ?? "") +
                  "&attacker_ua=" + Uri.EscapeDataString(userAgent ?? "");

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation("User-Agent", $"SecureApp honey-account login={login} ip={ip}");
            using var response = await _http.SendAsync(request);
            return response.IsSuccessStatusCode;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Nie udało się wysłać alertu Canarytokens");
            return false;
        }
    }
}