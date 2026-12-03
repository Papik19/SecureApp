using Microsoft.AspNetCore.DataProtection;
using OtpNet;
using QRCoder;
using SecureApp.Models;

namespace SecureApp.Security;


public class TotpService
{
    private const string Issuer = "SecureApp";
    private readonly IDataProtector _storageProtector;
    private readonly ITimeLimitedDataProtector _setupProtector;

    public TotpService(IDataProtectionProvider provider)
    {
        _storageProtector = provider.CreateProtector("SecureApp.Totp.Secret");
        _setupProtector = provider.CreateProtector("SecureApp.Totp.Setup").ToTimeLimitedDataProtector();
    }

    public string GenerateSecret() => Base32Encoding.ToString(KeyGeneration.GenerateRandomKey(20)); 

    
    public string ProtectSetupSecret(string secret) => _setupProtector.Protect(secret, TimeSpan.FromMinutes(10));
    public string UnprotectSetupSecret(string protectedSecret) => _setupProtector.Unprotect(protectedSecret);

    public string ProtectForStorage(string secret) => _storageProtector.Protect(secret);

    public bool VerifyCode(string secretBase32, string? code, out long timeStep)
    {
        timeStep = 0;
        code = (code ?? "").Replace(" ", "");
        if (code.Length != 6 || !code.All(char.IsDigit)) return false;

        var totp = new Totp(Base32Encoding.ToBytes(secretBase32));   
        return totp.VerifyTotp(code, out timeStep, VerificationWindow.RfcSpecifiedNetworkDelay);
    }

    
    public bool VerifyLogin(User user, string? code)
    {
        if (!user.TotpEnabled || user.TotpSecretProtected == null) return false;

        string secret;
        try { secret = _storageProtector.Unprotect(user.TotpSecretProtected); }
        catch { return false; }

        if (!VerifyCode(secret, code, out long step)) return false;
        if (step <= user.TotpLastTimeStep) return false;   

        user.TotpLastTimeStep = step;
        return true;
    }

    public string QrCodeDataUri(string login, string secret)
    {
        var uri = $"otpauth://totp/{Uri.EscapeDataString(Issuer)}:{Uri.EscapeDataString(login)}" +
                  $"?secret={secret}&issuer={Uri.EscapeDataString(Issuer)}&digits=6&period=30";

        var generator = new QRCodeGenerator();
        var data = generator.CreateQrCode(uri, QRCodeGenerator.ECCLevel.Q);
        byte[] png = new PngByteQRCode(data).GetGraphic(6);
        return "data:image/png;base64," + Convert.ToBase64String(png);
    }
}