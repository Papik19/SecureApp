using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Models;

namespace SecureApp.Security;
public class AlertService
{
    public const int R1Threshold = 5;
    public static readonly TimeSpan R1Window = TimeSpan.FromMinutes(5);
    public const int R2Threshold = 3;
    public static readonly TimeSpan R2Window = TimeSpan.FromMinutes(10);

    private static readonly string[] FailedLoginTypes =
    {
        SecurityEventTypes.LoginFailed, SecurityEventTypes.LoginWhileLocked, SecurityEventTypes.TotpFailed
    };

    private static readonly string[] AccountRemovalTypes =
    {
        SecurityEventTypes.UserDeleted, SecurityEventTypes.UserBlocked
    };

    private readonly AppDbContext _db;

    public AlertService(AppDbContext db) => _db = db;

    public async Task<List<SecurityAlert>> EvaluateAsync(SecurityEvent e)
    {
        var raised = new List<SecurityAlert>();
        if (string.IsNullOrEmpty(e.Login)) return raised;

        if (FailedLoginTypes.Contains(e.Type))
        {
            var since = e.CreatedAt - R1Window;
            int count = await _db.SecurityEvents.CountAsync(x =>
                x.Login == e.Login && FailedLoginTypes.Contains(x.Type) && x.CreatedAt >= since);

            if (count >= R1Threshold)
            {
                var alert = await CreateAsync("R1", "R1:" + e.Login,
                    $"{count} nieudanych logowań na konto {e.Login} w ciągu 5 minut (ostatnia próba z IP {e.IpAddress}).",
                    R1Window);
                if (alert != null) raised.Add(alert);
            }
        }

        if (AccountRemovalTypes.Contains(e.Type))
        {
            var since = e.CreatedAt - R2Window;
            var targets = await _db.SecurityEvents
                .Where(x => x.Login == e.Login && AccountRemovalTypes.Contains(x.Type) && x.CreatedAt >= since)
                .Select(x => x.Target)
                .ToListAsync();

            if (targets.Count >= R2Threshold)
            {
                var alert = await CreateAsync("R2", "R2:" + e.Login,
                    $"Administrator {e.Login} usunął lub zablokował {targets.Count} kont w ciągu 10 minut: {string.Join(", ", targets.Distinct())}.",
                    R2Window);
                if (alert != null) raised.Add(alert);
            }
        }

        return raised;
    }

    public async Task<SecurityAlert?> CreateAsync(string rule, string ruleKey, string message, TimeSpan dedupWindow)
    {
        var since = DateTime.UtcNow - dedupWindow;
        if (await _db.SecurityAlerts.AnyAsync(a => a.RuleKey == ruleKey && a.CreatedAt >= since))
            return null;

        var alert = new SecurityAlert
        {
            CreatedAt = DateTime.UtcNow,
            Rule = rule,
            RuleKey = AuditChain.Sanitize(ruleKey, 120)!,
            Message = AuditChain.Sanitize(message, 500)!
        };
        _db.SecurityAlerts.Add(alert);
        await _db.SaveChangesAsync();
        return alert;
    }

    public Task<int> CountUnreadAsync() => _db.SecurityAlerts.CountAsync(a => !a.IsRead);
}