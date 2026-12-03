using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

public class HomeController : Controller
{
    private readonly AppDbContext _db;

    public HomeController(AppDbContext db) => _db = db;

    
    public async Task<IActionResult> Index()
    {
        int userId = User.GetUserId()!.Value;
        var user = await _db.Users
            .Include(u => u.Role).ThenInclude(r => r.RolePermissions).ThenInclude(rp => rp.Permission)
            .FirstAsync(u => u.Id == userId);
        var settings = await _db.SecuritySettings.AsNoTracking().FirstAsync();
        var sessionId = User.GetSessionId();
        var session = await _db.UserSessions.AsNoTracking().FirstOrDefaultAsync(s => s.Id == sessionId);

        return View(new DashboardViewModel
        {
            CurrentUser = user,
            Permissions = user.Role.RolePermissions.Select(rp => rp.Permission).OrderBy(p => p.Code).ToList(),
            Session = session,
            SessionIdleMinutes = settings.SessionIdleMinutes,
            PasswordExpiresAt = settings.PasswordExpiryDays > 0
                ? user.PasswordChangedAt.AddDays(settings.PasswordExpiryDays)
                : null
        });
    }

    
    [AllowAnonymous]
    public IActionResult Error(int? id)
    {
        if (id is >= 400 and < 600) Response.StatusCode = id.Value;
        ViewData["Code"] = id;
        return View();
    }
}