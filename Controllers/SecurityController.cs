using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

[RequirePermission(Perm.SecurityLogView)]
public class SecurityController : Controller
{
    private readonly AppDbContext _db;
    private readonly SecurityEventLogger _events;
    private readonly CaptchaService _captcha;
    private readonly CanaryService _canary;

    public SecurityController(AppDbContext db, SecurityEventLogger events, CaptchaService captcha, CanaryService canary)
    {
        _db = db;
        _events = events;
        _captcha = captcha;
        _canary = canary;
    }

    public async Task<IActionResult> Index(string? type = null)
    {
        var now = DateTime.UtcNow;
        var windowStart = now - LoginThrottleService.LockoutDuration;

        var throttles = await _db.LoginThrottles
            .Where(t => t.LockedUntil > now || t.WindowStartedAt > windowStart)
            .OrderByDescending(t => t.LockedUntil)
            .ThenByDescending(t => t.FailedCount)
            .ToListAsync();

        var query = _db.SecurityEvents.AsQueryable();
        if (!string.IsNullOrEmpty(type)) query = query.Where(e => e.Type == type);
        var events = await query.OrderByDescending(e => e.Id).Take(300).ToListAsync();

        return View(new SecurityViewModel
        {
            Throttles = throttles,
            Events = events,
            TypeFilter = type,
            HoneyAccounts = _canary.HoneyAccounts,
            CanaryConfigured = _canary.IsConfigured,
            TurnstileTestMode = _captcha.TurnstileInTestMode,
            ReCaptchaTestMode = _captcha.ReCaptchaInTestMode
        });
    }

    [HttpPost]
    public async Task<IActionResult> Unlock(string key)
    {
        var t = await _db.LoginThrottles.FindAsync(key);
        if (t != null)
        {
            _db.LoginThrottles.Remove(t);
            await _db.SaveChangesAsync();
            await _events.LogAsync(SecurityEventTypes.AdminUnlock, User.Identity?.Name, null, null, $"Odblokowano: {key}");
            TempData["Success"] = $"Zdjęto blokadę: {key}";
        }
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> UnlockAll()
    {
        int removed = await _db.LoginThrottles.ExecuteDeleteAsync();
        await _events.LogAsync(SecurityEventTypes.AdminUnlock, User.Identity?.Name, null, null, $"Usunięto wszystkie blokady i liczniki ({removed})");
        TempData["Success"] = $"Usunięto wszystkie blokady i liczniki ({removed}).";
        return RedirectToAction(nameof(Index));
    }
}