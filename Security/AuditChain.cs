using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecureApp.Models;

namespace SecureApp.Security;

public static class AuditChain
{
    public static readonly string Genesis = new('0', 128);

    public static readonly SemaphoreSlim Gate = new(1, 1);

    private const char FieldSeparator = '\u001F';   
    private const char ChainSeparator = '\u001E';

    public static string ComputeHash(SecurityEvent e, string previousHash)
    {
        var createdUtc = DateTime.SpecifyKind(e.CreatedAt, DateTimeKind.Utc)
            .ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);

        var canonical = string.Join(FieldSeparator,
            e.Id.ToString(CultureInfo.InvariantCulture),
            createdUtc,
            e.Type,
            e.Result,
            e.Login ?? "",
            e.Target ?? "",
            e.IpAddress ?? "",
            e.UserAgent ?? "",
            e.Details ?? "");

        byte[] hash = SHA512.HashData(Encoding.UTF8.GetBytes(previousHash + ChainSeparator + canonical));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string? Sanitize(string? value, int maxLength)
    {
        if (value == null) return null;

        var sb = new StringBuilder(value.Length);
        foreach (char ch in value)
        {
            switch (ch)
            {
                case '\r': sb.Append("\\r"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (char.IsControl(ch) || ch == (char)0x2028 || ch == (char)0x2029)
                        sb.Append("\\u").Append(((int)ch).ToString("X4"));
                    else
                        sb.Append(ch);
                    break;
            }
        }

        var result = sb.ToString();
        return result.Length <= maxLength ? result : result[..(maxLength - 1)] + "…";
    }
}

public record AuditAnchor(int LastId, string LastHash, DateTime UpdatedAtUtc);

public class AuditAnchorStore
{
    private readonly string _path;

    public AuditAnchorStore(IWebHostEnvironment env)
    {
        var dir = Path.Combine(env.ContentRootPath, "audit");
        Directory.CreateDirectory(dir);
        _path = Path.Combine(dir, "audit-anchor.json");
    }

    public string FilePath => _path;

    public AuditAnchor? Read()
    {
        try
        {
            return File.Exists(_path) ? JsonSerializer.Deserialize<AuditAnchor>(File.ReadAllText(_path)) : null;
        }
        catch
        {
            return null;
        }
    }

    public void Write(int lastId, string lastHash) =>
        File.WriteAllText(_path, JsonSerializer.Serialize(new AuditAnchor(lastId, lastHash, DateTime.UtcNow)));
}