using Microsoft.EntityFrameworkCore;
using SecureApp.Models;
using SecureApp.Security;

namespace SecureApp.Data;

public class DbSeeder
{
    private readonly AppDbContext _db;
    private readonly PasswordService _passwords;
    private readonly IConfiguration _config;

    public DbSeeder(AppDbContext db, PasswordService passwords, IConfiguration config)
    {
        _db = db;
        _passwords = passwords;
        _config = config;
    }

    private static readonly string[] DefaultForbiddenWords =
    {
        "secureapp", "uczelnia", "uniwersytet", "politechnika",
        "styczeń", "luty", "marzec", "kwiecień", "maj", "czerwiec",
        "lipiec", "sierpień", "wrzesień", "październik", "listopad", "grudzień",
        "wiosna", "lato", "jesień", "zima",
        "january", "february", "march", "april", "june", "july", "august",
        "september", "october", "november", "december",
        "spring", "summer", "autumn", "winter"
    };

    private static readonly (string Login, string FirstName, string LastName, string Role)[] TestUsers =
    {
        ("kierownik1", "Anna", "Nowak", RoleNames.Kierownik),
        ("redaktor1", "Piotr", "Wiśniewski", RoleNames.Redaktor),
        ("redaktor2", "Katarzyna", "Wójcik", RoleNames.Redaktor),
        ("pracownik1", "Tomasz", "Kamiński", RoleNames.Pracownik),
        ("pracownik2", "Magdalena", "Lewandowska", RoleNames.Pracownik),
        ("czytelnik1", "Jan", "Zieliński", RoleNames.Czytelnik),
        ("czytelnik2", "Agnieszka", "Szymańska", RoleNames.Czytelnik),
    };

    public async Task SeedAsync(bool resetAdmin)
    {
        foreach (var (code, description) in Perm.All)
        {
            var p = await _db.Permissions.FirstOrDefaultAsync(x => x.Code == code);
            if (p == null) _db.Permissions.Add(new Permission { Code = code, Description = description });
            else p.Description = description;
        }
        await _db.SaveChangesAsync();
        var perms = await _db.Permissions.ToDictionaryAsync(p => p.Code);

        foreach (var (name, spec) in RoleNames.Matrix)
        {
            var role = await _db.Roles.Include(r => r.RolePermissions).FirstOrDefaultAsync(r => r.Name == name);
            if (role == null)
            {
                role = new Role { Name = name };
                _db.Roles.Add(role);
            }
            role.Description = spec.Description;

            var wanted = spec.Permissions.Select(code => perms[code].Id).ToHashSet();
            role.RolePermissions.RemoveAll(rp => !wanted.Contains(rp.PermissionId));
            foreach (var pid in wanted.Where(pid => role.RolePermissions.All(rp => rp.PermissionId != pid)))
                role.RolePermissions.Add(new RolePermission { PermissionId = pid });
        }
        await _db.SaveChangesAsync();

        if (!await _db.SecuritySettings.AnyAsync())
            _db.SecuritySettings.Add(new SecuritySettings { Id = 1 });

        if (!await _db.ForbiddenWords.AnyAsync())
            foreach (var w in DefaultForbiddenWords)
                _db.ForbiddenWords.Add(new ForbiddenWord { Word = w });

        await _db.SaveChangesAsync();

        var roles = await _db.Roles.ToDictionaryAsync(r => r.Name);
        var newPasswords = new List<(string Login, string Password, DateTime ExpiresAt)>();

        var admin = await _db.Users.FirstOrDefaultAsync(u => u.IsSystemAccount);
        if (admin == null)
        {
            admin = new User
            {
                Login = "ADMIN",
                NormalizedLogin = "ADMIN",
                FirstName = "Administrator",
                LastName = "Systemu",
                RoleId = roles[RoleNames.Administrator].Id,
                IsSystemAccount = true,
                CreatedAt = DateTime.UtcNow
            };
            var otp = _passwords.SetOneTimePassword(admin);
            _db.Users.Add(admin);
            await _db.SaveChangesAsync();
            newPasswords.Add((admin.Login, otp, admin.OneTimePasswordExpiresAt!.Value));
        }
        else if (resetAdmin)
        {
            var otp = _passwords.SetOneTimePassword(admin);
            admin.IsBlocked = false;
            admin.TotpEnabled = false;
            admin.TotpSecretProtected = null;
            admin.TotpLastTimeStep = 0;
            await _db.SaveChangesAsync();
            await _db.RevokeSessionsAsync(admin.Id);
            newPasswords.Add((admin.Login, otp, admin.OneTimePasswordExpiresAt!.Value));
        }

        if (_config.GetValue<bool>("Seed:CreateTestUsers") && !await _db.Users.AnyAsync(u => !u.IsSystemAccount))
        {
            foreach (var t in TestUsers)
            {
                var user = new User
                {
                    Login = t.Login,
                    NormalizedLogin = t.Login.ToUpperInvariant(),
                    FirstName = t.FirstName,
                    LastName = t.LastName,
                    RoleId = roles[t.Role].Id,
                    CreatedAt = DateTime.UtcNow
                };
                var otp = _passwords.SetOneTimePassword(user);
                _db.Users.Add(user);
                newPasswords.Add((user.Login, otp, user.OneTimePasswordExpiresAt!.Value));
            }
            await _db.SaveChangesAsync();

            var redaktor = await _db.Users.FirstAsync(u => u.NormalizedLogin == "REDAKTOR1");
            var pracownik = await _db.Users.FirstAsync(u => u.NormalizedLogin == "PRACOWNIK1");
            var now = DateTime.UtcNow;
            _db.Articles.AddRange(
                new Article { Title = "Witamy w portalu", Content = "Pierwszy opublikowany artykuł.", IsPublished = true, AuthorId = redaktor.Id, CreatedAt = now, UpdatedAt = now },
                new Article { Title = "Szkic redaktora", Content = "Ten artykuł nie jest jeszcze opublikowany.", AuthorId = redaktor.Id, CreatedAt = now, UpdatedAt = now },
                new Article { Title = "Szkic pracownika", Content = "Szkic widoczny dla autora, redaktorów i kierownika.", AuthorId = pracownik.Id, CreatedAt = now, UpdatedAt = now });
            await _db.SaveChangesAsync();
        }

        if (newPasswords.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine("================= HASŁA JEDNORAZOWE (ważne 12 h) =================");
            foreach (var (login, password, expiresAt) in newPasswords)
                Console.WriteLine($"  {login,-12} {password,-36} do {expiresAt.ToLocalTime():yyyy-MM-dd HH:mm}");
            Console.WriteLine("==================================================================");
            Console.WriteLine();
        }
    }
}