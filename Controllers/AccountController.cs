using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Models;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

public class AccountController : Controller
{
    
    private const string GenericLoginError = "Login lub hasło niepoprawne";

    private readonly AppDbContext _db;
    private readonly IPasswordHasher _hasher;
    private readonly PasswordService _passwords;
    private readonly TotpService _totp;

    public AccountController(AppDbContext db, IPasswordHasher hasher, PasswordService passwords, TotpService totp)
    {
        _db = db;
        _hasher = hasher;
        _passwords = passwords;
        _totp = totp;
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

        var normalized = model.Login.Trim().ToUpperInvariant();
        var user = await _db.Users.Include(u => u.Role).FirstOrDefaultAsync(u => u.NormalizedLogin == normalized);

        if (user == null)
        {
            _hasher.VerifyDummy(model.Password);   
            ModelState.AddModelError(string.Empty, GenericLoginError);
            return View(model);
        }

        if (!_hasher.Verify(user.PasswordHash, model.Password))
        {
            ModelState.AddModelError(string.Empty, GenericLoginError);
            return View(model);
        }

        
        if (user.IsBlocked)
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

        if (!ModelState.IsValid) return View(model);

        if (!_totp.VerifyLogin(user, model.Code))
        {
            ModelState.AddModelError(nameof(model.Code), "Nieprawidłowy kod weryfikacyjny.");
            return View(model);
        }

        await _db.SaveChangesAsync();   
        await HttpContext.SignOutAsync(AuthSchemes.TwoFactor);
        await SignInUserAsync(user);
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

     
        if (!model.IsForced && !_hasher.Verify(user.PasswordHash, model.OldPassword ?? ""))
            ModelState.AddModelError(nameof(model.OldPassword), "Obecne hasło jest niepoprawne.");

        if (ModelState.IsValid)
        {
            foreach (var error in await _passwords.ValidateAsync(model.NewPassword, user))
                ModelState.AddModelError(nameof(model.NewPassword), error);
        }

        if (!ModelState.IsValid) return View(model);

        await _passwords.SetPasswordAsync(user, model.NewPassword);
        await _db.RevokeSessionsAsync(user.Id, exceptSessionId: User.GetSessionId());   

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
            ModelState.AddModelError(nameof(model.Code), "Nieprawidłowy kod. Sprawdź, czy czas w telefonie jest ustawiony automatycznie.");
            return View("TwoFactor", SetupModel(user.Login, secret));
        }

        user.TotpSecretProtected = _totp.ProtectForStorage(secret);
        user.TotpEnabled = true;
        user.TotpLastTimeStep = step;
        await _db.SaveChangesAsync();

        TempData["Success"] = "Uwierzytelnianie dwuskładnikowe (TOTP) zostało włączone.";
        return RedirectToAction(nameof(TwoFactor));
    }

    [HttpPost]
    public async Task<IActionResult> DisableTwoFactor(string? password)
    {
        var user = await CurrentUserAsync();
        if (!_hasher.Verify(user.PasswordHash, password ?? ""))
        {
            TempData["Error"] = "Niepoprawne hasło – 2FA nie zostało wyłączone.";
            return RedirectToAction(nameof(TwoFactor));
        }

        user.TotpEnabled = false;
        user.TotpSecretProtected = null;
        user.TotpLastTimeStep = 0;
        await _db.SaveChangesAsync();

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
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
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