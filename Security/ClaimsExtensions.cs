using System.Security.Claims;

namespace SecureApp.Security;

public static class ClaimsExtensions
{
    public const string SessionIdClaim = "session_id";

    public static int? GetUserId(this ClaimsPrincipal principal)
    {
        var value = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        return int.TryParse(value, out var id) ? id : null;
    }

    public static string? GetSessionId(this ClaimsPrincipal principal) =>
        principal.FindFirst(SessionIdClaim)?.Value;
}