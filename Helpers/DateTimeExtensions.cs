namespace SecureApp.Helpers;


public static class DateTimeExtensions
{
    public static string ToLocalText(this DateTime utc) =>
        DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd HH:mm");

    public static string ToLocalText(this DateTime? utc) =>
        utc.HasValue ? utc.Value.ToLocalText() : "—";
}