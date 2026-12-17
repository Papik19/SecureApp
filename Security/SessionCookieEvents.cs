using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Helpers;

namespace SecureApp.Security;

public static class SessionCookieEvents
{
    public const string MustChangePasswordKey = "MustChangePassword";
    public const string SessionIdleMinutesKey = "SessionIdleMinutes";
    private const string SessionExpiredKey = "SessionExpired";

    public static async Task ValidateAsync(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal;
        var sessionId = principal?.GetSessionId();
        var userId = principal?.GetUserId();
        if (sessionId == null || userId == null)
        {
            await RejectAsync(context, idle: false);
            return;
        }

        var db = context.HttpContext.RequestServices.GetRequiredService<AppDbContext>();
        var session = await db.UserSessions.Include(s => s.User).FirstOrDefaultAsync(s => s.Id == sessionId);

        if (session == null || session.RevokedAt != null || session.UserId != userId || session.User.IsBlocked)
        {
            await RejectAsync(context, idle: false);
            return;
        }

        var settings = await db.SecuritySettings.AsNoTracking().FirstAsync();
        var now = DateTime.UtcNow;

        if (now - session.LastActivityAt > TimeSpan.FromMinutes(settings.SessionIdleMinutes))
        {
            session.RevokedAt = now;   
            await db.SaveChangesAsync();

            var log = context.HttpContext.RequestServices.GetRequiredService<SecurityEventLogger>();
            await log.LogAsync(SecurityEventTypes.SessionExpired, session.User.Login, context.HttpContext.ClientIp(),
                context.HttpContext.UserAgent(), $"Wylogowanie po {settings.SessionIdleMinutes} min bezczynności");

            await RejectAsync(context, idle: true);
            return;
        }

        session.LastActivityAt = now;
        await db.SaveChangesAsync();

        bool passwordExpired = settings.PasswordExpiryDays > 0 &&
                               session.User.PasswordChangedAt.AddDays(settings.PasswordExpiryDays) < now;

        context.HttpContext.Items[MustChangePasswordKey] = session.User.MustChangePassword || passwordExpired;
        context.HttpContext.Items[SessionIdleMinutesKey] = settings.SessionIdleMinutes;
    }

    private static async Task RejectAsync(CookieValidatePrincipalContext context, bool idle)
    {
        if (idle) context.HttpContext.Items[SessionExpiredKey] = true;
        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync(AuthSchemes.Main);
    }

    public static Task RedirectToLogin(RedirectContext<CookieAuthenticationOptions> context)
    {
        var url = context.RedirectUri;
        if (context.HttpContext.Items.ContainsKey(SessionExpiredKey))
            url += (url.Contains('?') ? "&" : "?") + "expired=true";
        context.Response.Redirect(url);
        return Task.CompletedTask;
    }

    public static async Task AccessDenied(RedirectContext<CookieAuthenticationOptions> context)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;

        var http = context.HttpContext;
        var log = http.RequestServices.GetRequiredService<SecurityEventLogger>();
        await log.LogAsync(SecurityEventTypes.AccessDenied, http.User.Identity?.Name, http.ClientIp(), http.UserAgent(),
            $"{http.Request.Method} {http.Request.Path}");
    }
}