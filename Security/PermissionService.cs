using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;

namespace SecureApp.Security;

public interface IPermissionService
{
    Task<IReadOnlyCollection<string>> GetAsync(ClaimsPrincipal user);
    Task<bool> HasAsync(ClaimsPrincipal user, string permission);
}


public class PermissionService : IPermissionService
{
    private readonly AppDbContext _db;
    private HashSet<string>? _cache;   

    public PermissionService(AppDbContext db) => _db = db;

    public async Task<IReadOnlyCollection<string>> GetAsync(ClaimsPrincipal user)
    {
        if (_cache != null) return _cache;

        int? userId = user.GetUserId();
        if (user.Identity?.IsAuthenticated != true || userId == null)
            return _cache = new HashSet<string>();

        var codes = await _db.Users
            .Where(u => u.Id == userId && !u.IsBlocked)
            .SelectMany(u => u.Role.RolePermissions.Select(rp => rp.Permission.Code))
            .ToListAsync();

        return _cache = codes.ToHashSet();
    }

    public async Task<bool> HasAsync(ClaimsPrincipal user, string permission) =>
        (await GetAsync(user)).Contains(permission);
}