using System.ComponentModel.DataAnnotations;

namespace SecureApp.Models;

public class User
{
    public int Id { get; set; }

    [MaxLength(32)]
    public string Login { get; set; } = "";

    [MaxLength(32)]
    public string NormalizedLogin { get; set; } = "";

    [MaxLength(100)]
    public string FirstName { get; set; } = "";

    [MaxLength(100)]
    public string LastName { get; set; } = "";

    [MaxLength(200)]
    public string PasswordHash { get; set; } = "";

    public int RoleId { get; set; }
    public Role Role { get; set; } = null!;

    public bool IsSystemAccount { get; set; }

    public bool IsBlocked { get; set; }

    public bool MustChangePassword { get; set; }
    public DateTime? OneTimePasswordExpiresAt { get; set; }

    public DateTime PasswordChangedAt { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? LastLoginAt { get; set; }

    public bool TotpEnabled { get; set; }
    [MaxLength(500)]
    public string? TotpSecretProtected { get; set; }  
    public long TotpLastTimeStep { get; set; }          

    public List<PasswordHistoryEntry> PasswordHistory { get; set; } = new();
}

public class Role
{
    public int Id { get; set; }

    [MaxLength(50)]
    public string Name { get; set; } = "";

    [MaxLength(200)]
    public string Description { get; set; } = "";

    public List<RolePermission> RolePermissions { get; set; } = new();
    public List<User> Users { get; set; } = new();
}

public class Permission
{
    public int Id { get; set; }

    [MaxLength(50)]
    public string Code { get; set; } = "";

    [MaxLength(200)]
    public string Description { get; set; } = "";
}

public class RolePermission
{
    public int RoleId { get; set; }
    public Role Role { get; set; } = null!;

    public int PermissionId { get; set; }
    public Permission Permission { get; set; } = null!;
}

public class PasswordHistoryEntry
{
    public int Id { get; set; }
    public int UserId { get; set; }

    [MaxLength(200)]
    public string PasswordHash { get; set; } = "";

    public DateTime CreatedAt { get; set; }
}

public class UserSession
{
    [MaxLength(32)]
    public string Id { get; set; } = "";      
    public int UserId { get; set; }
    public User User { get; set; } = null!;

    public DateTime CreatedAt { get; set; }
    public DateTime LastActivityAt { get; set; }
    public DateTime? RevokedAt { get; set; }   

    [MaxLength(64)]
    public string? IpAddress { get; set; }

    [MaxLength(256)]
    public string? UserAgent { get; set; }
}

public class SecuritySettings
{
    public int Id { get; set; }
    public int MinPasswordLength { get; set; } = 14;           
    public bool ForbiddenWordsRuleEnabled { get; set; }         
    public int PasswordExpiryDays { get; set; }                 
    public int SessionIdleMinutes { get; set; } = 15;
    public int PasswordHistoryCount { get; set; } = 5;

    public int MaxFailedLoginAttempts { get; set; } = 5;        
    public int MaxFailedAttemptsPerIp { get; set; } = 20;       
}

public class LoginThrottle
{
    [Key]
    [MaxLength(100)]
    public string Key { get; set; } = "";

    public int FailedCount { get; set; }
    public DateTime WindowStartedAt { get; set; }
    public DateTime? LockedUntil { get; set; }
}

public class SecurityEvent
{
    public int Id { get; set; }                 
    public DateTime CreatedAt { get; set; }    

    [MaxLength(40)]
    public string Type { get; set; } = "";      

    [MaxLength(10)]
    public string Result { get; set; } = "";    
    [MaxLength(64)]
    public string? Login { get; set; }          

    [MaxLength(64)]
    public string? Target { get; set; }        

    [MaxLength(64)]
    public string? IpAddress { get; set; }      

    [MaxLength(256)]
    public string? UserAgent { get; set; }

    [MaxLength(500)]
    public string? Details { get; set; }        

    [MaxLength(128)]
    public string? Hash { get; set; }           
}

public class SecurityAlert
{
    public int Id { get; set; }
    public DateTime CreatedAt { get; set; }

    [MaxLength(20)]
    public string Rule { get; set; } = "";

    [MaxLength(120)]
    public string RuleKey { get; set; } = "";   

    [MaxLength(500)]
    public string Message { get; set; } = "";

    public bool IsRead { get; set; }

    [MaxLength(64)]
    public string? ReadBy { get; set; }
    public DateTime? ReadAt { get; set; }
}

public class ForbiddenWord
{
    public int Id { get; set; }

    [MaxLength(50)]
    public string Word { get; set; } = "";
}

public class Article
{
    public int Id { get; set; }

    [MaxLength(200)]
    public string Title { get; set; } = "";

    public string Content { get; set; } = "";
    public bool IsPublished { get; set; }

    public int? AuthorId { get; set; }
    public User? Author { get; set; }

    public DateTime CreatedAt { get; set; }
    public DateTime UpdatedAt { get; set; }
}