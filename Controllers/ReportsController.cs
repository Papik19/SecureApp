using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;


[RequirePermission(Perm.ReportsView)]
public class ReportsController : Controller
{
    private readonly AppDbContext _db;

    public ReportsController(AppDbContext db) => _db = db;

    public async Task<IActionResult> Index()
    {
        var settings = await _db.SecuritySettings.AsNoTracking().FirstAsync();
        var activeSince = DateTime.UtcNow.AddMinutes(-settings.SessionIdleMinutes);

        var perRole = await _db.Roles
            .OrderBy(r => r.Id)
            .Select(r => new { r.Name, Count = r.Users.Count })
            .ToListAsync();

        return View(new ReportViewModel
        {
            UsersPerRole = perRole.Select(x => (x.Name, x.Count)).ToList(),
            BlockedUsers = await _db.Users.CountAsync(u => u.IsBlocked),
            UsersWithTotp = await _db.Users.CountAsync(u => u.TotpEnabled),
            UsersWithOneTimePassword = await _db.Users.CountAsync(u => u.MustChangePassword),
            ActiveSessions = await _db.UserSessions.CountAsync(s => s.RevokedAt == null && s.LastActivityAt > activeSince),
            PublishedArticles = await _db.Articles.CountAsync(a => a.IsPublished),
            DraftArticles = await _db.Articles.CountAsync(a => !a.IsPublished)
        });
    }
}