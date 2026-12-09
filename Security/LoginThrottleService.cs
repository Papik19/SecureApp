using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Models;

namespace SecureApp.Security;

public class LoginThrottleService
{
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    private readonly AppDbContext _db;

    public LoginThrottleService(AppDbContext db) => _db = db;

    public static string LoginKey(string normalizedLogin) => "login:" + normalizedLogin;
    public static string IpKey(string ip) => "ip:" + ip;

    public async Task<DateTime?> GetLockedUntilAsync(string key)
    {
        var t = await _db.LoginThrottles.AsNoTracking().FirstOrDefaultAsync(x => x.Key == key);
        var now = DateTime.UtcNow;
        return t?.LockedUntil != null && t.LockedUntil > now
            ? DateTime.SpecifyKind(t.LockedUntil.Value, DateTimeKind.Utc)
            : null;
    }

    public async Task<(bool Locked, DateTime? LockedUntil, bool JustLocked)> RegisterFailureAsync(string key, int maxAttempts)
    {
        var now = DateTime.UtcNow;
        var t = await _db.LoginThrottles.FirstOrDefaultAsync(x => x.Key == key);
        if (t == null)
        {
            t = new LoginThrottle { Key = key, WindowStartedAt = now };
            _db.LoginThrottles.Add(t);
        }

        if (t.LockedUntil != null && t.LockedUntil > now)
            return (true, DateTime.SpecifyKind(t.LockedUntil.Value, DateTimeKind.Utc), false);

        if (t.LockedUntil != null || now - t.WindowStartedAt > LockoutDuration)
        {
            t.FailedCount = 0;
            t.WindowStartedAt = now;
            t.LockedUntil = null;
        }

        t.FailedCount++;
        bool justLocked = false;
        if (maxAttempts > 0 && t.FailedCount >= maxAttempts)
        {
            t.LockedUntil = now + LockoutDuration;
            justLocked = true;
        }

        await _db.SaveChangesAsync();
        return (t.LockedUntil != null, t.LockedUntil, justLocked);
    }

    public async Task ResetAsync(string key)
    {
        var t = await _db.LoginThrottles.FirstOrDefaultAsync(x => x.Key == key);
        if (t != null)
        {
            _db.LoginThrottles.Remove(t);
            await _db.SaveChangesAsync();
        }
    }
}