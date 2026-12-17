using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Models;

namespace SecureApp.Security;

public static class EventResults
{
    public const string Success = "SUCCESS";
    public const string Failure = "FAILURE";
    public const string Warning = "WARNING";

    public static string Label(string? result) => result switch
    {
        Success => "Sukces",
        Failure => "Błąd",
        Warning => "Ostrzeżenie",
        _ => result ?? ""
    };

    public static string Css(string? result) => result switch
    {
        Success => "text-success",
        Failure => "text-danger",
        Warning => "text-warning",
        _ => ""
    };
}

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
    public const string Logout = "Logout";
    public const string SessionExpired = "SessionExpired";

    public const string PasswordChanged = "PasswordChanged";
    public const string PasswordChangeFailed = "PasswordChangeFailed";
    public const string PasswordChangeCaptchaFailed = "PwdChangeCaptchaFailed";
    public const string TotpEnabled = "TotpEnabled";
    public const string TotpDisabled = "TotpDisabled";

    public const string UserCreated = "UserCreated";
    public const string UserUpdated = "UserUpdated";
    public const string RoleChanged = "RoleChanged";
    public const string UserBlocked = "UserBlocked";
    public const string UserUnblocked = "UserUnblocked";
    public const string UserDeleted = "UserDeleted";
    public const string UserPasswordReset = "UserPasswordReset";
    public const string SettingsChanged = "SettingsChanged";
    public const string ForbiddenWordAdded = "ForbiddenWordAdded";
    public const string ForbiddenWordRemoved = "ForbiddenWordRemoved";
    public const string AdminUnlock = "AdminUnlock";
    public const string AccessDenied = "AccessDenied";

    public const string LogExported = "LogExported";
    public const string LogVerified = "LogVerified";
    public const string LogTamperSuspected = "LogTamperSuspected";
    public const string AuditSealed = "AuditSealed";
    public const string AlertRaised = "AlertRaised";
    public const string AlertRead = "AlertRead";
    public const string CanaryWebhook = "CanaryWebhook";

    public static readonly Dictionary<string, (string Label, string Css, string Result)> Display = new()
    {
        [LoginSuccess] = ("Udane logowanie", "bg-success", EventResults.Success),
        [LoginFailed] = ("Nieudane logowanie", "bg-secondary", EventResults.Failure),
        [AccountLocked] = ("Blokada konta", "bg-danger", EventResults.Failure),
        [LoginWhileLocked] = ("Próba na zablokowanym koncie", "bg-warning text-dark", EventResults.Failure),
        [IpBlocked] = ("Blokada adresu IP", "bg-danger", EventResults.Failure),
        [CaptchaFailed] = ("CAPTCHA odrzucona", "bg-warning text-dark", EventResults.Failure),
        [HoneypotTriggered] = ("Pole-pułapka (bot)", "bg-dark", EventResults.Failure),
        [HoneyAccountUsed] = ("KONTO-PUŁAPKA", "bg-danger", EventResults.Warning),
        [TotpFailed] = ("Błędny kod TOTP", "bg-warning text-dark", EventResults.Failure),
        [Logout] = ("Wylogowanie", "bg-light text-dark", EventResults.Success),
        [SessionExpired] = ("Wygaśnięcie sesji", "bg-light text-dark", EventResults.Warning),
        [PasswordChanged] = ("Zmiana hasła", "bg-info text-dark", EventResults.Success),
        [PasswordChangeFailed] = ("Nieudana zmiana hasła", "bg-warning text-dark", EventResults.Failure),
        [PasswordChangeCaptchaFailed] = ("reCAPTCHA odrzucona (zmiana hasła)", "bg-warning text-dark", EventResults.Failure),
        [TotpEnabled] = ("Włączenie 2FA", "bg-info text-dark", EventResults.Success),
        [TotpDisabled] = ("Wyłączenie 2FA", "bg-info text-dark", EventResults.Success),
        [UserCreated] = ("Utworzenie użytkownika", "bg-primary", EventResults.Success),
        [UserUpdated] = ("Edycja użytkownika", "bg-primary", EventResults.Success),
        [RoleChanged] = ("Zmiana roli", "bg-primary", EventResults.Success),
        [UserBlocked] = ("Zablokowanie użytkownika", "bg-danger", EventResults.Success),
        [UserUnblocked] = ("Odblokowanie użytkownika", "bg-primary", EventResults.Success),
        [UserDeleted] = ("Usunięcie użytkownika", "bg-danger", EventResults.Success),
        [UserPasswordReset] = ("Reset hasła przez admina", "bg-primary", EventResults.Success),
        [SettingsChanged] = ("Zmiana ustawień", "bg-primary", EventResults.Success),
        [ForbiddenWordAdded] = ("Dodanie słowa zakazanego", "bg-primary", EventResults.Success),
        [ForbiddenWordRemoved] = ("Usunięcie słowa zakazanego", "bg-primary", EventResults.Success),
        [AdminUnlock] = ("Zdjęcie blokady logowania", "bg-primary", EventResults.Success),
        [AccessDenied] = ("Odmowa dostępu (403)", "bg-danger", EventResults.Failure),
        [LogExported] = ("Eksport dziennika", "bg-secondary", EventResults.Success),
        [LogVerified] = ("Weryfikacja integralności", "bg-secondary", EventResults.Success),
        [LogTamperSuspected] = ("Niezgodność z kotwicą", "bg-danger", EventResults.Warning),
        [AuditSealed] = ("Zabezpieczenie starych wpisów", "bg-secondary", EventResults.Success),
        [AlertRaised] = ("ALERT", "bg-danger", EventResults.Warning),
        [AlertRead] = ("Odczytanie alertu", "bg-light text-dark", EventResults.Success),
        [CanaryWebhook] = ("Canarytokens (webhook)", "bg-danger", EventResults.Warning),
    };

    public static string DefaultResult(string type) =>
        Display.TryGetValue(type, out var d) ? d.Result : EventResults.Success;
}

public class SecurityEventLogger
{
    private readonly AppDbContext _db;
    private readonly AlertService _alerts;
    private readonly AuditAnchorStore _anchor;

    public SecurityEventLogger(AppDbContext db, AlertService alerts, AuditAnchorStore anchor)
    {
        _db = db;
        _alerts = alerts;
        _anchor = anchor;
    }

    public async Task LogAsync(string type, string? login, string? ip, string? userAgent,
        string? details = null, string? target = null, string? result = null)
    {
        var (entry, anchorMismatch) = await AppendAsync(type, login, ip, userAgent, details, target, result);

        if (anchorMismatch != null)
        {
            await AppendAsync(SecurityEventTypes.LogTamperSuspected, null, null, null, anchorMismatch, null, null);
            await RaiseAlertAsync("INTEGRITY", "INTEGRITY:anchor", "Koniec dziennika nie zgadza się z kotwicą: " + anchorMismatch,
                TimeSpan.FromMinutes(10));
        }

        foreach (var alert in await _alerts.EvaluateAsync(entry))
            await AppendAsync(SecurityEventTypes.AlertRaised, null, null, null, $"[{alert.Rule}] {alert.Message}", null, null);
    }

    public async Task RaiseAlertAsync(string rule, string ruleKey, string message, TimeSpan dedupWindow)
    {
        var alert = await _alerts.CreateAsync(rule, ruleKey, message, dedupWindow);
        if (alert != null)
            await AppendAsync(SecurityEventTypes.AlertRaised, null, null, null, $"[{alert.Rule}] {alert.Message}", null, null);
    }

    private async Task<(SecurityEvent Entry, string? AnchorMismatch)> AppendAsync(string type, string? login, string? ip,
        string? userAgent, string? details, string? target, string? result)
    {
        await AuditChain.Gate.WaitAsync();
        try
        {
            var last = await _db.SecurityEvents.AsNoTracking()
                .OrderByDescending(e => e.Id)
                .Select(e => new { e.Id, e.Hash })
                .FirstOrDefaultAsync();

            int lastId = last?.Id ?? 0;
            string previousHash = last?.Hash ?? AuditChain.Genesis;

            var anchor = _anchor.Read();
            string? mismatch = null;
            if (anchor != null && (anchor.LastId != lastId || anchor.LastHash != previousHash))
            {
                mismatch = anchor.LastId > lastId
                    ? $"kotwica wskazuje wpis #{anchor.LastId}, a ostatni wpis w bazie to #{lastId} (usunięto wpisy z końca dziennika)"
                    : $"skrót ostatniego wpisu #{lastId} różni się od zapisanego w kotwicy (wpis zmieniony)";
            }

            int newId = Math.Max(lastId, anchor?.LastId ?? 0) + 1;

            var entry = new SecurityEvent
            {
                Id = newId,
                CreatedAt = DateTime.UtcNow,
                Type = AuditChain.Sanitize(type, 40)!,
                Result = result ?? SecurityEventTypes.DefaultResult(type),
                Login = AuditChain.Sanitize(login, 64)?.ToUpperInvariant(),
                Target = AuditChain.Sanitize(target, 64)?.ToUpperInvariant(),
                IpAddress = AuditChain.Sanitize(ip, 64),
                UserAgent = AuditChain.Sanitize(userAgent, 256),
                Details = AuditChain.Sanitize(details, 500)
            };
            entry.Hash = AuditChain.ComputeHash(entry, previousHash);

            _db.SecurityEvents.Add(entry);
            await _db.SaveChangesAsync();
            _anchor.Write(entry.Id, entry.Hash);

            return (entry, mismatch);
        }
        finally
        {
            AuditChain.Gate.Release();
        }
    }
}