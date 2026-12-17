using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Helpers;
using SecureApp.Models;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

[RequirePermission(Perm.SettingsManage)]
public class SettingsController : Controller
{
    private readonly AppDbContext _db;
    private readonly SecurityEventLogger _events;

    public SettingsController(AppDbContext db, SecurityEventLogger events)
    {
        _db = db;
        _events = events;
    }

    private Task LogAsync(string type, string details) =>
        _events.LogAsync(type, User.Identity?.Name, HttpContext.ClientIp(), HttpContext.UserAgent(), details);

    [HttpGet]
    public async Task<IActionResult> Index()
    {
        var s = await _db.SecuritySettings.FirstAsync();
        return View(await WithWordsAsync(new SettingsViewModel
        {
            MinPasswordLength = s.MinPasswordLength,
            ForbiddenWordsRuleEnabled = s.ForbiddenWordsRuleEnabled,
            PasswordExpiryDays = s.PasswordExpiryDays,
            SessionIdleMinutes = s.SessionIdleMinutes,
            PasswordHistoryCount = s.PasswordHistoryCount,
            MaxFailedLoginAttempts = s.MaxFailedLoginAttempts,
            MaxFailedAttemptsPerIp = s.MaxFailedAttemptsPerIp
        }));
    }

    [HttpPost]
    public async Task<IActionResult> Index(SettingsViewModel model)
    {
        if (!ModelState.IsValid) return View(await WithWordsAsync(model));

        var s = await _db.SecuritySettings.FirstAsync();

        var changes = new List<string>();
        void Diff<T>(string name, T oldValue, T newValue)
        {
            if (!EqualityComparer<T>.Default.Equals(oldValue, newValue)) changes.Add($"{name}: {oldValue} → {newValue}");
        }
        Diff("Min. długość hasła", s.MinPasswordLength, model.MinPasswordLength);
        Diff("Reguła słów zakazanych", s.ForbiddenWordsRuleEnabled, model.ForbiddenWordsRuleEnabled);
        Diff("Ważność hasła (dni)", s.PasswordExpiryDays, model.PasswordExpiryDays);
        Diff("Bezczynność sesji (min)", s.SessionIdleMinutes, model.SessionIdleMinutes);
        Diff("Historia haseł", s.PasswordHistoryCount, model.PasswordHistoryCount);
        Diff("Limit błędów na konto", s.MaxFailedLoginAttempts, model.MaxFailedLoginAttempts);
        Diff("Limit błędów na IP", s.MaxFailedAttemptsPerIp, model.MaxFailedAttemptsPerIp);

        s.MinPasswordLength = model.MinPasswordLength;
        s.ForbiddenWordsRuleEnabled = model.ForbiddenWordsRuleEnabled;
        s.PasswordExpiryDays = model.PasswordExpiryDays;
        s.SessionIdleMinutes = model.SessionIdleMinutes;
        s.PasswordHistoryCount = model.PasswordHistoryCount;
        s.MaxFailedLoginAttempts = model.MaxFailedLoginAttempts;
        s.MaxFailedAttemptsPerIp = model.MaxFailedAttemptsPerIp;
        await _db.SaveChangesAsync();

        if (changes.Count > 0)
            await LogAsync(SecurityEventTypes.SettingsChanged, string.Join("; ", changes));

        TempData["Success"] = "Zapisano ustawienia bezpieczeństwa.";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> AddWord(string? word)
    {
        word = (word ?? "").Trim().ToLowerInvariant();
        if (word.Length < 3 || word.Length > 50)
        {
            TempData["Error"] = "Słowo musi mieć od 3 do 50 znaków.";
            return RedirectToAction(nameof(Index));
        }

        var simplified = PasswordService.Simplify(word, 'i');
        var existing = await _db.ForbiddenWords.Select(w => w.Word).ToListAsync();
        if (existing.Any(w => PasswordService.Simplify(w, 'i') == simplified))
        {
            TempData["Error"] = $"Słowo „{word}” jest już w słowniku.";
            return RedirectToAction(nameof(Index));
        }

        _db.ForbiddenWords.Add(new ForbiddenWord { Word = word });
        await _db.SaveChangesAsync();
        await LogAsync(SecurityEventTypes.ForbiddenWordAdded, $"Dodano słowo: {word}");
        TempData["Success"] = $"Dodano słowo „{word}”.";
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> RemoveWord(int id)
    {
        var word = await _db.ForbiddenWords.FindAsync(id);
        if (word != null)
        {
            _db.ForbiddenWords.Remove(word);
            await _db.SaveChangesAsync();
            await LogAsync(SecurityEventTypes.ForbiddenWordRemoved, $"Usunięto słowo: {word.Word}");
            TempData["Success"] = $"Usunięto słowo „{word.Word}”.";
        }
        return RedirectToAction(nameof(Index));
    }

    private async Task<SettingsViewModel> WithWordsAsync(SettingsViewModel model)
    {
        model.Words = await _db.ForbiddenWords.OrderBy(w => w.Word).ToListAsync();
        return model;
    }
}