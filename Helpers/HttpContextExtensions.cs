namespace SecureApp.Helpers;

public static class HttpContextExtensions
{
    public static string ClientIp(this HttpContext context)
    {
        var ip = context.Connection.RemoteIpAddress;
        if (ip == null) return "unknown";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return ip.ToString();
    }

    public static string UserAgent(this HttpContext context) => context.Request.Headers.UserAgent.ToString();
}