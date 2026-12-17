using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Mvc.Rendering;
using SecureApp.Models;

namespace SecureApp.ViewModels;

public class LoginViewModel
{
    [Required(ErrorMessage = "Podaj login.")]
    [Display(Name = "Login")]
    public string Login { get; set; } = "";

    [Required(ErrorMessage = "Podaj hasło.")]
    [DataType(DataType.Password)]
    [Display(Name = "Hasło")]
    public string Password { get; set; } = "";

    public string? ReturnUrl { get; set; }
    public bool Expired { get; set; }
    public bool LoggedOut { get; set; }

    public string? Website { get; set; }

    public DateTime? LockedUntilUtc { get; set; }
    public bool LockedByIp { get; set; }
}

public class TwoFactorLoginViewModel
{
    [Required(ErrorMessage = "Podaj kod z aplikacji.")]
    [Display(Name = "Kod z aplikacji uwierzytelniającej")]
    public string Code { get; set; } = "";

    public string? ReturnUrl { get; set; }
}

public class ChangePasswordViewModel
{
    [DataType(DataType.Password)]
    [Display(Name = "Obecne hasło")]
    public string? OldPassword { get; set; }

    [Required(ErrorMessage = "Podaj nowe hasło.")]
    [DataType(DataType.Password)]
    [Display(Name = "Nowe hasło")]
    public string NewPassword { get; set; } = "";

    [Required(ErrorMessage = "Powtórz nowe hasło.")]
    [DataType(DataType.Password)]
    [Compare(nameof(NewPassword), ErrorMessage = "Hasła nie są identyczne.")]
    [Display(Name = "Powtórz nowe hasło")]
    public string ConfirmPassword { get; set; } = "";

    public bool IsForced { get; set; }
    public string? ForcedReason { get; set; }
    public int MinLength { get; set; }
    public bool ForbiddenWordsRule { get; set; }
}

public class TwoFactorViewModel
{
    public bool Enabled { get; set; }
    public string? SecretBase32 { get; set; }
    public string? ProtectedSecret { get; set; }
    public string? QrCodeDataUri { get; set; }

    [Display(Name = "Kod z aplikacji")]
    public string? Code { get; set; }
}

public class UserFormViewModel
{
    public int Id { get; set; }

    [Required(ErrorMessage = "Podaj login.")]
    [RegularExpression("^[a-zA-Z0-9._-]{3,32}$",
        ErrorMessage = "Login: 3–32 znaki (litery bez polskich znaków, cyfry, kropka, myślnik, podkreślnik).")]
    [Display(Name = "Login")]
    public string Login { get; set; } = "";

    [Required(ErrorMessage = "Podaj imię.")]
    [MaxLength(100)]
    [Display(Name = "Imię")]
    public string FirstName { get; set; } = "";

    [Required(ErrorMessage = "Podaj nazwisko.")]
    [MaxLength(100)]
    [Display(Name = "Nazwisko")]
    public string LastName { get; set; } = "";

    [Range(1, int.MaxValue, ErrorMessage = "Wybierz rolę.")]
    [Display(Name = "Rola")]
    public int RoleId { get; set; }

    public bool IsSystemAccount { get; set; }
    public bool IsBlocked { get; set; }
    public bool TotpEnabled { get; set; }
    public List<SelectListItem> Roles { get; set; } = new();
}

public class OneTimePasswordViewModel
{
    public string Login { get; set; } = "";
    public string FullName { get; set; } = "";
    public string Password { get; set; } = "";
    public string ExpiresAt { get; set; } = "";
    public bool IsReset { get; set; }
}

public class SettingsViewModel
{
    [Range(8, 64, ErrorMessage = "Dozwolony zakres: 8–64.")]
    [Display(Name = "Minimalna długość hasła")]
    public int MinPasswordLength { get; set; }

    [Display(Name = "Włącz regułę wariantu 10: hasło nie może zawierać słów ze słownika zakazanych")]
    public bool ForbiddenWordsRuleEnabled { get; set; }

    [Range(0, 365, ErrorMessage = "Dozwolony zakres: 0–365.")]
    [Display(Name = "Ważność hasła w dniach (0 = bez wygasania)")]
    public int PasswordExpiryDays { get; set; }

    [Range(1, 240, ErrorMessage = "Dozwolony zakres: 1–240.")]
    [Display(Name = "Czas bezczynności sesji (minuty)")]
    public int SessionIdleMinutes { get; set; }

    [Range(0, 24, ErrorMessage = "Dozwolony zakres: 0–24.")]
    [Display(Name = "Liczba poprzednich haseł, których nie można użyć ponownie")]
    public int PasswordHistoryCount { get; set; }

    [Range(1, 50, ErrorMessage = "Dozwolony zakres: 1–50.")]
    [Display(Name = "Liczba błędnych logowań, po której konto jest blokowane na 15 minut")]
    public int MaxFailedLoginAttempts { get; set; }

    [Range(0, 1000, ErrorMessage = "Dozwolony zakres: 0–1000.")]
    [Display(Name = "Limit błędnych logowań z jednego adresu IP w ciągu 15 minut (0 = wyłączony)")]
    public int MaxFailedAttemptsPerIp { get; set; }

    public List<ForbiddenWord> Words { get; set; } = new();
}

public class ArticleFormViewModel
{
    public int Id { get; set; }

    [Required(ErrorMessage = "Podaj tytuł.")]
    [MaxLength(200)]
    [Display(Name = "Tytuł")]
    public string Title { get; set; } = "";

    [Required(ErrorMessage = "Podaj treść.")]
    [MaxLength(10000)]
    [Display(Name = "Treść")]
    public string Content { get; set; } = "";
}

public class DashboardViewModel
{
    public User CurrentUser { get; set; } = null!;
    public List<Permission> Permissions { get; set; } = new();
    public UserSession? Session { get; set; }
    public int SessionIdleMinutes { get; set; }
    public DateTime? PasswordExpiresAt { get; set; }
}

public class ReportViewModel
{
    public List<(string Role, int Count)> UsersPerRole { get; set; } = new();
    public int BlockedUsers { get; set; }
    public int UsersWithTotp { get; set; }
    public int UsersWithOneTimePassword { get; set; }
    public int ActiveSessions { get; set; }
    public int PublishedArticles { get; set; }
    public int DraftArticles { get; set; }
}

public class SecurityViewModel
{
    public List<LoginThrottle> Throttles { get; set; } = new();
    public IReadOnlyList<string> HoneyAccounts { get; set; } = Array.Empty<string>();
    public bool CanaryConfigured { get; set; }
    public bool TurnstileTestMode { get; set; }
    public bool ReCaptchaTestMode { get; set; }
}

public class AuditFilter
{
    public string? User { get; set; }
    public string? Type { get; set; }
    public string? Result { get; set; }

    [DataType(DataType.Date)]
    public DateTime? From { get; set; }

    [DataType(DataType.Date)]
    public DateTime? To { get; set; }

    public string Describe()
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(User)) parts.Add($"użytkownik={User}");
        if (!string.IsNullOrWhiteSpace(Type)) parts.Add($"typ={Type}");
        if (!string.IsNullOrWhiteSpace(Result)) parts.Add($"wynik={Result}");
        if (From.HasValue) parts.Add($"od={From:yyyy-MM-dd}");
        if (To.HasValue) parts.Add($"do={To:yyyy-MM-dd}");
        return parts.Count > 0 ? string.Join(", ", parts) : "brak";
    }
}

public class AuditViewModel
{
    public AuditFilter Filter { get; set; } = new();
    public List<SecurityEvent> Events { get; set; } = new();
    public int TotalMatching { get; set; }
    public int TotalAll { get; set; }
    public int Limit { get; set; }
}