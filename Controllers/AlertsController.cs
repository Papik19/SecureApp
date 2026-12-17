using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Helpers;
using SecureApp.Security;

namespace SecureApp.Controllers;

[RequirePermission(Perm.SecurityLogView)]
public class AlertsController : Controller
{
    private readonly AppDbContext _db;
    private readonly SecurityEventLogger _events;

    public AlertsController(AppDbContext db, SecurityEventLogger events)
    {
        _db = db;
        _events = events;
    }

    public async Task<IActionResult> Index() =>
        View(await _db.SecurityAlerts.OrderByDescending(a => a.Id).Take(200).ToListAsync());

    [HttpPost]
    public async Task<IActionResult> MarkRead(int id)
    {
        var alert = await _db.SecurityAlerts.FindAsync(id);
        if (alert != null && !alert.IsRead)
        {
            alert.IsRead = true;
            alert.ReadBy = User.Identity?.Name;
            alert.ReadAt = DateTime.UtcNow;
            await _db.SaveChangesAsync();
            await _events.LogAsync(SecurityEventTypes.AlertRead, User.Identity?.Name, HttpContext.ClientIp(),
                HttpContext.UserAgent(), $"Odczytano alert #{alert.Id} [{alert.Rule}]");
        }
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> MarkAllRead()
    {
        var unread = await _db.SecurityAlerts.Where(a => !a.IsRead).ToListAsync();
        foreach (var a in unread)
        {
            a.IsRead = true;
            a.ReadBy = User.Identity?.Name;
            a.ReadAt = DateTime.UtcNow;
        }
        await _db.SaveChangesAsync();
        if (unread.Count > 0)
            await _events.LogAsync(SecurityEventTypes.AlertRead, User.Identity?.Name, HttpContext.ClientIp(),
                HttpContext.UserAgent(), $"Odczytano wszystkie alerty ({unread.Count})");
        return RedirectToAction(nameof(Index));
    }
}