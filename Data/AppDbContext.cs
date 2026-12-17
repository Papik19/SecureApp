using Microsoft.EntityFrameworkCore;
using SecureApp.Models;

namespace SecureApp.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

    public DbSet<User> Users => Set<User>();
    public DbSet<Role> Roles => Set<Role>();
    public DbSet<Permission> Permissions => Set<Permission>();
    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();
    public DbSet<PasswordHistoryEntry> PasswordHistory => Set<PasswordHistoryEntry>();
    public DbSet<UserSession> UserSessions => Set<UserSession>();
    public DbSet<SecuritySettings> SecuritySettings => Set<SecuritySettings>();
    public DbSet<ForbiddenWord> ForbiddenWords => Set<ForbiddenWord>();
    public DbSet<Article> Articles => Set<Article>();
    public DbSet<LoginThrottle> LoginThrottles => Set<LoginThrottle>();
    public DbSet<SecurityEvent> SecurityEvents => Set<SecurityEvent>();
    public DbSet<SecurityAlert> SecurityAlerts => Set<SecurityAlert>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<User>().HasIndex(u => u.NormalizedLogin).IsUnique();
        b.Entity<User>()
            .HasOne(u => u.Role).WithMany(r => r.Users)
            .HasForeignKey(u => u.RoleId).OnDelete(DeleteBehavior.Restrict);

        b.Entity<Role>().HasIndex(r => r.Name).IsUnique();
        b.Entity<Permission>().HasIndex(p => p.Code).IsUnique();

        b.Entity<RolePermission>().HasKey(rp => new { rp.RoleId, rp.PermissionId });
        b.Entity<RolePermission>()
            .HasOne(rp => rp.Role).WithMany(r => r.RolePermissions)
            .HasForeignKey(rp => rp.RoleId).OnDelete(DeleteBehavior.Cascade);
        b.Entity<RolePermission>()
            .HasOne(rp => rp.Permission).WithMany()
            .HasForeignKey(rp => rp.PermissionId).OnDelete(DeleteBehavior.Cascade);

        b.Entity<PasswordHistoryEntry>()
            .HasOne<User>().WithMany(u => u.PasswordHistory)
            .HasForeignKey(h => h.UserId).OnDelete(DeleteBehavior.Cascade);

        b.Entity<UserSession>()
            .HasOne(s => s.User).WithMany()
            .HasForeignKey(s => s.UserId).OnDelete(DeleteBehavior.Cascade);

        b.Entity<ForbiddenWord>().HasIndex(w => w.Word).IsUnique();

        b.Entity<Article>()
            .HasOne(a => a.Author).WithMany()
            .HasForeignKey(a => a.AuthorId).OnDelete(DeleteBehavior.SetNull);

        b.Entity<SecuritySettings>().Property(s => s.MaxFailedLoginAttempts).HasDefaultValue(5);
        b.Entity<SecuritySettings>().Property(s => s.MaxFailedAttemptsPerIp).HasDefaultValue(20);

        b.Entity<SecurityEvent>().HasIndex(e => e.CreatedAt);
        b.Entity<SecurityEvent>().HasIndex(e => e.Type);
        b.Entity<SecurityEvent>().HasIndex(e => e.Login);

        b.Entity<SecurityAlert>().HasIndex(a => a.RuleKey);
        b.Entity<SecurityAlert>().HasIndex(a => a.IsRead);
    }
}

public static class AppDbContextExtensions
{
    public static Task<int> RevokeSessionsAsync(this AppDbContext db, int userId, string? exceptSessionId = null)
    {
        DateTime? now = DateTime.UtcNow;
        return db.UserSessions
            .Where(s => s.UserId == userId && s.RevokedAt == null && s.Id != exceptSessionId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.RevokedAt, now));
    }
}