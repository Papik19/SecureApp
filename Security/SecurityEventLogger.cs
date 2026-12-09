using SecureApp.Data;
using SecureApp.Models;

namespace SecureApp.Security;

public static class SecurityEventTypes
{
    public const string LoginSuccess = "LoginSuccess";
    public const string LoginFailed = "LoginFailed";
    public const string AccountLocked = "AccountLocked";
    public const string LoginWhileLocked = "LoginWhileLocked";
    public const string IpBlocked = "IpBlocked";
    public const string CaptchaFailed = "CaptchaFailed";
    public const string HoneypotTriggered = "HoneypotTriggered";
    public const string HoneyAccountUsed = "HoneyAccountUsed";
    public const string TotpFailed = "TotpFailed";
    public const string PasswordChanged = "PasswordChanged";
    public const string PasswordChangeCaptchaFailed = "PwdChangeCaptchaFailed";
    public const string Logout = "Logout";
    public const string AdminUnlock = "AdminUnlock";

    public static readonly Dictionary<string, (string Label, string Css)> Display = new()
    {
        [LoginSuccess] = ("Udane logowanie", "bg-success"),
        [LoginFailed] = ("Nieudane logowanie", "bg-secondary"),
        [AccountLocked] = ("Blokada konta", "bg-danger"),
        [LoginWhileLocked] = ("Próba na zablokowanym koncie", "bg-warning text-dark"),
        [IpBlocked] = ("Blokada adresu IP", "bg-danger"),
        [CaptchaFailed] = ("CAPTCHA odrzucona", "bg-warning text-dark"),
        [HoneypotTriggered] = ("Pole-pułapka (bot)", "bg-dark"),
        [HoneyAccountUsed] = ("KONTO-PUŁAPKA", "bg-danger"),
        [TotpFailed] = ("Błędny kod TOTP", "bg-warning text-dark"),
        [PasswordChanged] = ("Zmiana hasła", "bg-info text-dark"),
        [PasswordChangeCaptchaFailed] = ("reCAPTCHA odrzucona (zmiana hasła)", "bg-warning text-dark"),
        [Logout] = ("Wylogowanie", "bg-light text-dark"),
        [AdminUnlock] = ("Odblokowanie przez admina", "bg-primary"),
    };
}

public class SecurityEventLogger
{
    private readonly AppDbContext _db;

    public SecurityEventLogger(AppDbContext db) => _db = db;

    public async Task LogAsync(string type, string? login, string? ip, string? userAgent, string? details = null)
    {
        _db.SecurityEvents.Add(new SecurityEvent
        {
            CreatedAt = DateTime.UtcNow,
            Type = type,
            Login = Cut(login, 64),
            IpAddress = Cut(ip, 64),
            UserAgent = Cut(userAgent, 256),
            Details = Cut(details, 500)
        });
        await _db.SaveChangesAsync();
    }

    private static string? Cut(string? s, int max) =>
        s == null ? null : s.Length <= max ? s : s[..max];
}