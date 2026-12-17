using System.Net.Http.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace SecureApp.Security;

public class CaptchaOptions
{
    public CaptchaKeys Turnstile { get; set; } = new();
    public CaptchaKeys ReCaptcha { get; set; } = new();
}

public class CaptchaKeys
{
    public string SiteKey { get; set; } = "";
    public string SecretKey { get; set; } = "";
}

public record CaptchaResult(bool Success, string[] ErrorCodes);

public class CaptchaService
{
    private const string TurnstileVerifyUrl = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
    private const string ReCaptchaVerifyUrl = "https://www.google.com/recaptcha/api/siteverify";

    private const string TurnstileTestSecret = "1x0000000000000000000000000000000AA";
    private const string ReCaptchaTestSecret = "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe";

    private readonly HttpClient _http;
    private readonly CaptchaOptions _options;
    private readonly ILogger<CaptchaService> _logger;

    public CaptchaService(HttpClient http, IOptions<CaptchaOptions> options, ILogger<CaptchaService> logger)
    {
        _http = http;
        _options = options.Value;
        _logger = logger;
    }

    public string TurnstileSiteKey => _options.Turnstile.SiteKey;
    public string ReCaptchaSiteKey => _options.ReCaptcha.SiteKey;
    public bool TurnstileInTestMode => _options.Turnstile.SecretKey == TurnstileTestSecret;
    public bool ReCaptchaInTestMode => _options.ReCaptcha.SecretKey == ReCaptchaTestSecret;

    public Task<CaptchaResult> VerifyTurnstileAsync(string? token, string? ip) =>
        VerifyAsync(TurnstileVerifyUrl, _options.Turnstile.SecretKey, token, ip);

    public Task<CaptchaResult> VerifyReCaptchaAsync(string? token, string? ip) =>
        VerifyAsync(ReCaptchaVerifyUrl, _options.ReCaptcha.SecretKey, token, ip);

    private async Task<CaptchaResult> VerifyAsync(string url, string secret, string? token, string? ip)
    {
        if (string.IsNullOrWhiteSpace(token))
            return new CaptchaResult(false, new[] { "missing-input-response" });
        if (token.Length > 2048)
            return new CaptchaResult(false, new[] { "invalid-input-response" });

        var form = new Dictionary<string, string> { ["secret"] = secret, ["response"] = token };
        
        if (!string.IsNullOrEmpty(ip) && System.Net.IPAddress.TryParse(ip, out var addr) && !System.Net.IPAddress.IsLoopback(addr))
            form["remoteip"] = ip;

        try
        {
            using var content = new FormUrlEncodedContent(form);
            using var response = await _http.PostAsync(url, content);
            var result = await response.Content.ReadFromJsonAsync<SiteVerifyResponse>();
            if (result?.Success != true)
                _logger.LogWarning("CAPTCHA odrzucona ({Url}): kody={Codes}, hostname={Host}, długość tokenu={Len}, klucz tajny kończy się na ...{Tail}",
                    url, string.Join(",", result?.ErrorCodes ?? Array.Empty<string>()), result?.Hostname, token.Length,
                    secret.Length > 4 ? secret[^4..] : secret);
            return new CaptchaResult(result?.Success == true, result?.ErrorCodes ?? Array.Empty<string>());
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Weryfikacja CAPTCHA niedostępna ({Url})", url);
            return new CaptchaResult(false, new[] { "verification-unavailable" });
        }
    }

    private class SiteVerifyResponse
    {
        [JsonPropertyName("success")]
        public bool Success { get; set; }

        [JsonPropertyName("error-codes")]
        public string[]? ErrorCodes { get; set; }

        [JsonPropertyName("hostname")]
        public string? Hostname { get; set; }
    }
}