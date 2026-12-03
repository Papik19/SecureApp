using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace SecureApp.Security;

public interface IPasswordHasher
{
    string Hash(string password);
    bool Verify(string encodedHash, string password);
    void VerifyDummy(string password);
}

public class Argon2PasswordHasher : IPasswordHasher
{
    private const int MemoryKb = 19456;
    private const int Iterations = 2;
    private const int Parallelism = 1;
    private const int SaltSize = 16;
    private const int HashSize = 32;

    private readonly Lazy<string> _dummyHash;

    public Argon2PasswordHasher()
    {
        _dummyHash = new Lazy<string>(() => Hash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(16))));
    }

    public static string Normalize(string password) => password.Normalize(NormalizationForm.FormKC);

    public string Hash(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);   
        byte[] hash = Compute(password, salt, Iterations, MemoryKb, Parallelism, HashSize);
        return $"$argon2id$v=19$m={MemoryKb},t={Iterations},p={Parallelism}${ToB64(salt)}${ToB64(hash)}";
    }

    public bool Verify(string encodedHash, string password)
    {
        try
        {
            
            var parts = encodedHash.Split('$');
            if (parts.Length != 6 || parts[1] != "argon2id") return false;

            var prm = parts[3].Split(',')
                .Select(p => p.Split('='))
                .ToDictionary(p => p[0], p => int.Parse(p[1]));

            byte[] salt = FromB64(parts[4]);
            byte[] expected = FromB64(parts[5]);
            byte[] actual = Compute(password, salt, prm["t"], prm["m"], prm["p"], expected.Length);

            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false;
        }
    }

    public void VerifyDummy(string password) => Verify(_dummyHash.Value, password);

    private static byte[] Compute(string password, byte[] salt, int iterations, int memoryKb, int parallelism, int length)
    {
        using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(Normalize(password)))
        {
            Salt = salt,
            Iterations = iterations,
            MemorySize = memoryKb,
            DegreeOfParallelism = parallelism
        };
        return argon2.GetBytes(length);
    }

    private static string ToB64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=');

    private static byte[] FromB64(string s) =>
        Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
}