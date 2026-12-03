using System.Globalization;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Models;

namespace SecureApp.Security;

public class PasswordService
{
    public const int MaxLength = 128;

    private readonly AppDbContext _db;
    private readonly IPasswordHasher _hasher;

    private static readonly string[] BuiltInBlocklist =
    {
        "12345678901234", "123456789012345", "1234567890123456", "11111111111111", "00000000000000",
        "aaaaaaaaaaaaaa", "qwertyuiopasdf", "qwertyuiopasdfgh", "qwertyuiop1234", "qwerty12345678",
        "1qaz2wsx3edc4rfv", "zaq12wsxcde34rfv", "1q2w3e4r5t6y7u8i", "q1w2e3r4t5y6u7i8",
        "password123456", "passwordpassword", "password12345678", "iloveyou123456",
        "administrator1", "administrator123", "haslo123456789", "haslohaslohaslo",
        "mojehaslo12345", "superhaslo12345", "abcdefghijklmn", "abc123abc123abc",
        "trustno1trustno1", "letmein1234567", "welcome1234567", "changeme123456"
    };

    private static readonly Lazy<HashSet<string>> Blocklist = new(LoadBlocklist);

    public PasswordService(AppDbContext db, IPasswordHasher hasher)
    {
        _db = db;
        _hasher = hasher;
    }

    private static HashSet<string> LoadBlocklist()
    {
        var set = new HashSet<string>(BuiltInBlocklist, StringComparer.OrdinalIgnoreCase);
        var path = Path.Combine(Directory.GetCurrentDirectory(), "Data", "blocklist.txt");
        if (File.Exists(path))
        {
            foreach (var line in File.ReadLines(path))
            {
                var p = line.Trim();
                if (p.Length > 0) set.Add(p);
            }
        }
        return set;
    }

    public async Task<List<string>> ValidateAsync(string password, User? user)
    {
        var errors = new List<string>();
        var s = await _db.SecuritySettings.AsNoTracking().FirstAsync();
        var pwd = Argon2PasswordHasher.Normalize(password ?? "");
        int length = pwd.EnumerateRunes().Count();  

        if (length < s.MinPasswordLength)
            errors.Add($"Hasło musi mieć co najmniej {s.MinPasswordLength} znaków (podano {length}).");

        if (length > MaxLength)
            errors.Add($"Hasło może mieć maksymalnie {MaxLength} znaków.");

        if (Blocklist.Value.Contains(pwd))
            errors.Add("To hasło znajduje się na liście popularnych lub wyciekłych haseł.");

        if (s.ForbiddenWordsRuleEnabled)
        {
            var words = await _db.ForbiddenWords.Select(w => w.Word).ToListAsync();
            var hits = FindForbiddenWords(pwd, words);
            if (hits.Count > 0)
                errors.Add($"Hasło zawiera słowa zakazane w organizacji: {string.Join(", ", hits)}.");
        }

        if (errors.Count == 0 && user != null)
        {
            if (_hasher.Verify(user.PasswordHash, pwd))
            {
                errors.Add("Nowe hasło musi być inne niż obecne.");
            }
            else if (s.PasswordHistoryCount > 0)
            {
                var history = await _db.PasswordHistory
                    .Where(h => h.UserId == user.Id)
                    .OrderByDescending(h => h.CreatedAt)
                    .Take(s.PasswordHistoryCount)
                    .Select(h => h.PasswordHash)
                    .ToListAsync();

                if (history.Any(h => _hasher.Verify(h, pwd)))
                    errors.Add($"To hasło było już używane (sprawdzane jest {s.PasswordHistoryCount} ostatnich haseł).");
            }
        }

        return errors;
    }

    public static List<string> FindForbiddenWords(string password, IEnumerable<string> words)
    {
        var variants = new[] { Simplify(password, 'i'), Simplify(password, 'l') };
        return words
            .Where(w =>
            {
                var sw = Simplify(w, 'i');
                return sw.Length >= 3 && variants.Any(v => v.Contains(sw));
            })
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static string Simplify(string text, char oneAs)
    {
        var sb = new StringBuilder();
        foreach (char ch in text.ToLowerInvariant().Normalize(NormalizationForm.FormD))
        {
            if (CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.NonSpacingMark) continue;

            char c = ch switch
            {
                'ł' => 'l',
                '0' => 'o',
                '1' => oneAs,
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                '@' => 'a',
                '$' => 's',
                '!' => 'i',
                _ => ch
            };

            if (char.IsLetter(c)) sb.Append(c);
        }
        return sb.ToString();
    }

    public async Task SetPasswordAsync(User user, string newPassword)
    {
        var now = DateTime.UtcNow;
        var hash = _hasher.Hash(newPassword);

        user.PasswordHash = hash;
        user.PasswordChangedAt = now;
        user.MustChangePassword = false;
        user.OneTimePasswordExpiresAt = null;

        _db.PasswordHistory.Add(new PasswordHistoryEntry { UserId = user.Id, PasswordHash = hash, CreatedAt = now });
        await _db.SaveChangesAsync();

        
        var s = await _db.SecuritySettings.AsNoTracking().FirstAsync();
        var old = await _db.PasswordHistory
            .Where(h => h.UserId == user.Id)
            .OrderByDescending(h => h.CreatedAt)
            .Skip(Math.Max(s.PasswordHistoryCount, 1))
            .ToListAsync();
        if (old.Count > 0)
        {
            _db.PasswordHistory.RemoveRange(old);
            await _db.SaveChangesAsync();
        }
    }

    
    public string SetOneTimePassword(User user)
    {
        var otp = OneTimePasswordGenerator.Generate();
        user.PasswordHash = _hasher.Hash(otp);
        user.MustChangePassword = true;
        user.OneTimePasswordExpiresAt = DateTime.UtcNow + OneTimePasswordGenerator.Validity;
        user.PasswordChangedAt = DateTime.UtcNow;
        return otp;
    }
}