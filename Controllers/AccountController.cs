using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Helpers;
using SecureApp.Models;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

public class AccountController : Controller
{
    private const string GenericLoginError = "Login lub hasło niepoprawne";
    private const string CaptchaError = "Weryfikacja CAPTCHA nie powiodła się. Potwierdź, że nie jesteś robotem, i spróbuj ponownie.";

    private readonly AppDbContext _db;
    private readonly IPasswordHasher _hasher;
    private readonly PasswordService _passwords;
    private readonly TotpService _totp;
    private readonly LoginThrottleService _throttle;
    private readonly SecurityEventLogger _events;
    private readonly CaptchaService _captcha;
    private readonly CanaryService _canary;

    public AccountController(AppDbContext db, IPasswordHasher hasher, PasswordService passwords, TotpService totp,
        LoginThrottleService throttle, SecurityEventLogger events, CaptchaService captcha, CanaryService canary)
    {
        _db = db;
        _hasher = hasher;
        _passwords = passwords;
        _totp = totp;
        _throttle = throttle;
        _events = events;
        _captcha = captcha;
        _canary = canary;
    }


    [AllowAnonymous, HttpGet]
    public IActionResult Login(string? returnUrl = null, bool expired = false, bool loggedOut = false)
    {
        if (User.Identity?.IsAuthenticated == true) return RedirectToAction("Index", "Home");
        return View(new LoginViewModel { ReturnUrl = returnUrl, Expired = expired, LoggedOut = loggedOut });
    }

    [AllowAnonymous, HttpPost]
    public async Task<IActionResult> Login(LoginViewModel model)
    {
        if (!ModelState.IsValid) return View(model);

        var settings = await _db.SecuritySettings.AsNoTracking().FirstAsync();
        var ip = ClientIp();
        var ua = Request.Headers.UserAgent.ToString();
        var normalized = model.Login.Trim().ToUpperInvariant();
        var loginKey = LoginThrottleService.LoginKey(normalized);
        var ipKey = LoginThrottleService.IpKey(ip);

        if (settings.MaxFailedAttemptsPerIp > 0)
        {
            var ipLockedUntil = await _throttle.GetLockedUntilAsync(ipKey);
            if (ipLockedUntil != null)
            {
                await _events.LogAsync(SecurityEventTypes.IpBlocked, normalized, ip, ua, "Próba logowania z zablokowanego adresu IP");
                return LockedView(model, ipLockedUntil.Value, byIp: true);
            }
        }

        var user = await _db.Users.Include(u => u.Role).FirstOrDefaultAsync(u => u.NormalizedLogin == normalized);

        if (user == null && _canary.IsHoneyAccount(normalized))
        {
            bool sent = await _canary.TriggerAsync(normalized, ip, ua);
            await _events.LogAsync(SecurityEventTypes.HoneyAccountUsed, normalized, ip, ua,
                sent ? "Wysłano alert Canarytokens" : "Alert NIE został wysłany (brak Canary:AlertUrl lub błąd sieci)");
        }

        if (!string.IsNullOrEmpty(model.Website))
        {
            await _events.LogAsync(SecurityEventTypes.HoneypotTriggered, normalized, ip, ua,
                $"Wypełnione ukryte pole: \"{Cut(model.Website, 60)}\"");
            await RegisterIpFailureAsync(ipKey, settings, normalized, ip, ua);
            ModelState.AddModelError(string.Empty, GenericLoginError);
            return View(model);
        }

        var captcha = await _captcha.VerifyTurnstileAsync(Request.Form["cf-turnstile-response"].ToString(), ip);
        if (!captcha.Success)
        {
            await _events.LogAsync(SecurityEventTypes.CaptchaFailed, normalized, ip, ua,
                "Turnstile: " + (captcha.ErrorCodes.Length > 0 ? string.Join(", ", captcha.ErrorCodes) : "odrzucony"));
            await RegisterIpFailureAsync(ipKey, settings, normalized, ip, ua);
            ModelState.AddModelError(string.Empty, CaptchaError);
            return View(model);
        }

        var lockedUntil = await _throttle.GetLockedUntilAsync(loginKey);
        if (lockedUntil != null)
        {
            await _events.LogAsync(SecurityEventTypes.LoginWhileLocked, normalized, ip, ua);
            await RegisterIpFailureAsync(ipKey, settings, normalized, ip, ua);
            return LockedView(model, lockedUntil.Value, byIp: false);
        }

        bool passwordOk;
        if (user == null)
        {
            _hasher.VerifyDummy(model.Password); 
            passwordOk = false;
        }
        else
        {
            passwordOk = _hasher.Verify(user.PasswordHash, model.Password);
        }

        if (!passwordOk)
        {
            await _events.LogAsync(SecurityEventTypes.LoginFailed, normalized, ip, ua,
                user == null ? "Nieistniejący login" : "Błędne hasło");
            await RegisterIpFailureAsync(ipKey, settings, normalized, ip, ua);

            var result = await _throttle.RegisterFailureAsync(loginKey, settings.MaxFailedLoginAttempts);
            if (result.JustLocked)
                await _events.LogAsync(SecurityEventTypes.AccountLocked, normalized, ip, ua,
                    $"Blokada na 15 min po {settings.MaxFailedLoginAttempts} nieudanych próbach");
            if (result.Locked)
                return LockedView(model, result.LockedUntil!.Value, byIp: false);

            ModelState.AddModelError(string.Empty, GenericLoginError);
            return View(model);
        }

        await _throttle.ResetAsync(loginKey);

        if (user!.IsBlocked)
        {
            ModelState.AddModelError(string.Empty, "Konto jest zablokowane. Skontaktuj się z administratorem.");
            return View(model);
        }

        if (user.MustChangePassword && user.OneTimePasswordExpiresAt < DateTime.UtcNow)
        {
            ModelState.AddModelError(string.Empty, "Hasło jednorazowe wygasło. Poproś administratora o nowe.");
            return View(model);
        }

        if (user.TotpEnabled)
        {
            var identity = new ClaimsIdentity(
                new[] { new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()) }, AuthSchemes.TwoFactor);
            await HttpContext.SignInAsync(AuthSchemes.TwoFactor, new ClaimsPrincipal(identity));
            return RedirectToAction(nameof(LoginTwoFactor), new { returnUrl = model.ReturnUrl });
        }

        await SignInUserAsync(user);
        await _events.LogAsync(SecurityEventTypes.LoginSuccess, normalized, ip, ua);
        return RedirectToLocal(model.ReturnUrl);
    }

    [AllowAnonymous, HttpGet]
    public async Task<IActionResult> LoginTwoFactor(string? returnUrl = null)
    {
        var result = await HttpContext.AuthenticateAsync(AuthSchemes.TwoFactor);
        if (!result.Succeeded) return RedirectToAction(nameof(Login));
        return View(new TwoFactorLoginViewModel { ReturnUrl = returnUrl });
    }

    [AllowAnonymous, HttpPost]
    public async Task<IActionResult> LoginTwoFactor(TwoFactorLoginViewModel model)
    {
        var result = await HttpContext.AuthenticateAsync(AuthSchemes.TwoFactor);
        if (!result.Succeeded) return RedirectToAction(nameof(Login));

        int? userId = result.Principal!.GetUserId();
        var user = await _db.Users.Include(u => u.Role).FirstOrDefaultAsync(u => u.Id == userId);
        if (user == null || user.IsBlocked || !user.TotpEnabled)
        {
            await HttpContext.SignOutAsync(AuthSchemes.TwoFactor);
            return RedirectToAction(nameof(Login));
        }

        var settings = await _db.SecuritySettings.AsNoTracking().FirstAsync();
        var ip = ClientIp();
        var ua = Request.Headers.UserAgent.ToString();
        var loginKey = LoginThrottleService.LoginKey(user.NormalizedLogin);

        var lockedUntil = await _throttle.GetLockedUntilAsync(loginKey);
        if (lockedUntil != null)
        {
            await HttpContext.SignOutAsync(AuthSchemes.TwoFactor);
            TempData["Error"] = $"Konto tymczasowo zablokowane do {lockedUntil.Value.ToLocalText()}.";
            return RedirectToAction(nameof(Login));
        }

        if (!ModelState.IsValid) return View(model);

        if (!_totp.VerifyLogin(user, model.Code))
        {
            await _events.LogAsync(SecurityEventTypes.TotpFailed, user.NormalizedLogin, ip, ua);
            var r = await _throttle.RegisterFailureAsync(loginKey, settings.MaxFailedLoginAttempts);
            if (r.Locked)
            {
                if (r.JustLocked)
                    await _events.LogAsync(SecurityEventTypes.AccountLocked, user.NormalizedLogin, ip, ua, "Za dużo błędnych kodów TOTP");
                await HttpContext.SignOutAsync(AuthSchemes.TwoFactor);
                TempData["Error"] = $"Zbyt wiele błędnych kodów. Konto zablokowane do {r.LockedUntil!.Value.ToLocalText()}.";
                return RedirectToAction(nameof(Login));
            }

            ModelState.AddModelError(nameof(model.Code), "Nieprawidłowy kod weryfikacyjny.");
            return View(model);
        }

        await _db.SaveChangesAsync();  
        await _throttle.ResetAsync(loginKey);
        await HttpContext.SignOutAsync(AuthSchemes.TwoFactor);
        await SignInUserAsync(user);
        await _events.LogAsync(SecurityEventTypes.LoginSuccess, user.NormalizedLogin, ip, ua, "Hasło + TOTP");
        return RedirectToLocal(model.ReturnUrl);
    }

    [HttpPost]
    public async Task<IActionResult> Logout()
    {
        var sessionId = User.GetSessionId();
        if (sessionId != null)
        {
            var session = await _db.UserSessions.FindAsync(sessionId);
            if (session != null && session.RevokedAt == null)
            {
                session.RevokedAt = DateTime.UtcNow;   
                await _db.SaveChangesAsync();
            }
        }

        await _events.LogAsync(SecurityEventTypes.Logout, User.Identity?.Name?.ToUpperInvariant(), ClientIp(),
            Request.Headers.UserAgent.ToString());
        await HttpContext.SignOutAsync(AuthSchemes.Main);
        return RedirectToAction(nameof(Login), new { loggedOut = true });
    }

    [HttpGet]
    public async Task<IActionResult> ChangePassword()
    {
        var user = await CurrentUserAsync();
        return View(await BuildChangePasswordModelAsync(user, new ChangePasswordViewModel()));
    }

    [HttpPost]
    public async Task<IActionResult> ChangePassword(ChangePasswordViewModel model)
    {
        var user = await CurrentUserAsync();
        await BuildChangePasswordModelAsync(user, model);
        var ip = ClientIp();
        var ua = Request.Headers.UserAgent.ToString();

        var captcha = await _captcha.VerifyReCaptchaAsync(Request.Form["g-recaptcha-response"].ToString(), ip);
        if (!captcha.Success)
        {
            await _events.LogAsync(SecurityEventTypes.PasswordChangeCaptchaFailed, user.NormalizedLogin, ip, ua,
                "reCAPTCHA: " + (captcha.ErrorCodes.Length > 0 ? string.Join(", ", captcha.ErrorCodes) : "odrzucony"));
            ModelState.AddModelError(string.Empty,
                "Formularz odrzucony: brak poprawnego tokenu reCAPTCHA. Zaznacz pole „Nie jestem robotem” i spróbuj ponownie.");
            return View(model);
        }

        var reasons = new List<string>();
        if (!ModelState.IsValid) reasons.Add("niepoprawnie wypełniony formularz (np. różne hasła)");

        if (!model.IsForced && !_hasher.Verify(user.PasswordHash, model.OldPassword ?? ""))
        {
            ModelState.AddModelError(nameof(model.OldPassword), "Obecne hasło jest niepoprawne.");
            reasons.Add("błędne obecne hasło");
        }

        if (ModelState.IsValid)
        {
            var policyErrors = await _passwords.ValidateAsync(model.NewPassword, user);
            foreach (var error in policyErrors)
                ModelState.AddModelError(nameof(model.NewPassword), error);
        
            if (policyErrors.Count > 0) reasons.Add($"nowe hasło nie spełnia polityki ({policyErrors.Count} naruszeń)");
        }

        if (!ModelState.IsValid)
        {
            await _events.LogAsync(SecurityEventTypes.PasswordChangeFailed, user.NormalizedLogin, ip, ua,
                "Powód: " + string.Join("; ", reasons));
            return View(model);
        }

        await _passwords.SetPasswordAsync(user, model.NewPassword);
        await _db.RevokeSessionsAsync(user.Id, exceptSessionId: User.GetSessionId());  
        await _events.LogAsync(SecurityEventTypes.PasswordChanged, user.NormalizedLogin, ip, ua,
            model.IsForced ? "Ustawiono własne hasło (wymuszona zmiana)" : "Zmiana hasła przez użytkownika; inne sesje zakończone");

        TempData["Success"] = "Hasło zostało zmienione.";
        return RedirectToAction("Index", "Home");
    }

    private async Task<ChangePasswordViewModel> BuildChangePasswordModelAsync(User user, ChangePasswordViewModel model)
    {
        var settings = await _db.SecuritySettings.AsNoTracking().FirstAsync();
        model.IsForced = HttpContext.Items[SessionCookieEvents.MustChangePasswordKey] is true;
        model.MinLength = settings.MinPasswordLength;
        model.ForbiddenWordsRule = settings.ForbiddenWordsRuleEnabled;
        model.ForcedReason = !model.IsForced ? null
            : user.MustChangePassword
                ? "Zalogowano hasłem jednorazowym nadanym przez administratora. Ustaw własne hasło, aby kontynuować."
                : "Twoje hasło wygasło. Ustaw nowe hasło, aby kontynuować.";
        return model;
    }

    [HttpGet]
    public async Task<IActionResult> TwoFactor()
    {
        var user = await CurrentUserAsync();
        if (user.TotpEnabled) return View(new TwoFactorViewModel { Enabled = true });
        return View(SetupModel(user.Login, _totp.GenerateSecret()));
    }

    [HttpPost]
    public async Task<IActionResult> EnableTwoFactor(TwoFactorViewModel model)
    {
        var user = await CurrentUserAsync();
        if (user.TotpEnabled) return RedirectToAction(nameof(TwoFactor));

        string secret;
        try { secret = _totp.UnprotectSetupSecret(model.ProtectedSecret ?? ""); }
        catch
        {
            TempData["Error"] = "Czas na konfigurację minął. Zeskanuj nowy kod QR.";
            return RedirectToAction(nameof(TwoFactor));
        }

        if (!_totp.VerifyCode(secret, model.Code, out long step))
        {
            await _events.LogAsync(SecurityEventTypes.TotpEnabled, user.NormalizedLogin, ClientIp(),
                Request.Headers.UserAgent.ToString(), "Błędny kod przy konfiguracji 2FA", result: EventResults.Failure);
            ModelState.AddModelError(nameof(model.Code), "Nieprawidłowy kod. Sprawdź, czy czas w telefonie jest ustawiony automatycznie.");
            return View("TwoFactor", SetupModel(user.Login, secret));
        }

        user.TotpSecretProtected = _totp.ProtectForStorage(secret);
        user.TotpEnabled = true;
        user.TotpLastTimeStep = step;
        await _db.SaveChangesAsync();
        await _events.LogAsync(SecurityEventTypes.TotpEnabled, user.NormalizedLogin, ClientIp(),
            Request.Headers.UserAgent.ToString(), "Włączono uwierzytelnianie dwuskładnikowe (TOTP)");

        TempData["Success"] = "Uwierzytelnianie dwuskładnikowe (TOTP) zostało włączone.";
        return RedirectToAction(nameof(TwoFactor));
    }

    [HttpPost]
    public async Task<IActionResult> DisableTwoFactor(string? password)
    {
        var user = await CurrentUserAsync();
        if (!_hasher.Verify(user.PasswordHash, password ?? ""))
        {
            await _events.LogAsync(SecurityEventTypes.TotpDisabled, user.NormalizedLogin, ClientIp(),
                Request.Headers.UserAgent.ToString(), "Odmowa: błędne hasło", result: EventResults.Failure);
            TempData["Error"] = "Niepoprawne hasło – 2FA nie zostało wyłączone.";
            return RedirectToAction(nameof(TwoFactor));
        }

        user.TotpEnabled = false;
        user.TotpSecretProtected = null;
        user.TotpLastTimeStep = 0;
        await _db.SaveChangesAsync();
        await _events.LogAsync(SecurityEventTypes.TotpDisabled, user.NormalizedLogin, ClientIp(),
            Request.Headers.UserAgent.ToString(), "Wyłączono uwierzytelnianie dwuskładnikowe");

        TempData["Success"] = "Uwierzytelnianie dwuskładnikowe zostało wyłączone.";
        return RedirectToAction(nameof(TwoFactor));
    }

    private TwoFactorViewModel SetupModel(string login, string secret) => new()
    {
        Enabled = false,
        SecretBase32 = secret,
        ProtectedSecret = _totp.ProtectSetupSecret(secret),
        QrCodeDataUri = _totp.QrCodeDataUri(login, secret)
    };

    private async Task RegisterIpFailureAsync(string ipKey, SecuritySettings settings, string login, string ip, string ua)
    {
        if (settings.MaxFailedAttemptsPerIp <= 0) return;
        var r = await _throttle.RegisterFailureAsync(ipKey, settings.MaxFailedAttemptsPerIp);
        if (r.JustLocked)
            await _events.LogAsync(SecurityEventTypes.IpBlocked, login, ip, ua,
                $"Adres IP zablokowany na 15 min po {settings.MaxFailedAttemptsPerIp} nieudanych próbach");
    }

    private IActionResult LockedView(LoginViewModel model, DateTime lockedUntilUtc, bool byIp)
    {
        model.LockedUntilUtc = lockedUntilUtc;
        model.LockedByIp = byIp;
        return View(nameof(Login), model);
    }

    private string ClientIp() => HttpContext.ClientIp();

    private static string Cut(string s, int max) => s.Length <= max ? s : s[..max];

    private async Task SignInUserAsync(User user)
    {
        var now = DateTime.UtcNow;
        var userAgent = Request.Headers.UserAgent.ToString();

        var session = new UserSession
        {
            Id = Guid.NewGuid().ToString("N"),
            UserId = user.Id,
            CreatedAt = now,
            LastActivityAt = now,
            IpAddress = ClientIp(),
            UserAgent = userAgent.Length > 256 ? userAgent[..256] : userAgent
        };
        _db.UserSessions.Add(session);
        user.LastLoginAt = now;
        await _db.SaveChangesAsync();

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Login),
            new(ClaimTypes.Role, user.Role.Name),
            new(ClaimsExtensions.SessionIdClaim, session.Id)
        };
        var identity = new ClaimsIdentity(claims, AuthSchemes.Main);

        await HttpContext.SignInAsync(AuthSchemes.Main, new ClaimsPrincipal(identity),
            new AuthenticationProperties { IsPersistent = false });
    }

    private async Task<User> CurrentUserAsync()
    {
        int id = User.GetUserId() ?? throw new InvalidOperationException("Brak zalogowanego użytkownika.");
        return await _db.Users.Include(u => u.Role).FirstAsync(u => u.Id == id);
    }

    private IActionResult RedirectToLocal(string? returnUrl)
    {
        if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl)) return Redirect(returnUrl);
        return RedirectToAction("Index", "Home");
    }
}