using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Models;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

[RequirePermission(Perm.SettingsManage)]
public class SettingsController : Controller
{
    private readonly AppDbContext _db;

    public SettingsController(AppDbContext db) => _db = db;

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
        s.MinPasswordLength = model.MinPasswordLength;
        s.ForbiddenWordsRuleEnabled = model.ForbiddenWordsRuleEnabled;
        s.PasswordExpiryDays = model.PasswordExpiryDays;
        s.SessionIdleMinutes = model.SessionIdleMinutes;
        s.PasswordHistoryCount = model.PasswordHistoryCount;
        s.MaxFailedLoginAttempts = model.MaxFailedLoginAttempts;
        s.MaxFailedAttemptsPerIp = model.MaxFailedAttemptsPerIp;
        await _db.SaveChangesAsync();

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