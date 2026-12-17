using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Helpers;
using SecureApp.Models;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

[RequirePermission(Perm.SecurityLogView)]
public class AuditController : Controller
{
    private const int PageLimit = 500;

    private readonly AppDbContext _db;
    private readonly SecurityEventLogger _events;
    private readonly AuditIntegrityService _integrity;

    public AuditController(AppDbContext db, SecurityEventLogger events, AuditIntegrityService integrity)
    {
        _db = db;
        _events = events;
        _integrity = integrity;
    }

    public async Task<IActionResult> Index([FromQuery] AuditFilter filter)
    {
        var query = Apply(_db.SecurityEvents.AsNoTracking(), filter);
        return View(new AuditViewModel
        {
            Filter = filter,
            TotalMatching = await query.CountAsync(),
            TotalAll = await _db.SecurityEvents.CountAsync(),
            Events = await query.OrderByDescending(e => e.Id).Take(PageLimit).ToListAsync(),
            Limit = PageLimit
        });
    }

    public async Task<IActionResult> Export([FromQuery] AuditFilter filter, string format = "csv")
    {
        var events = await Apply(_db.SecurityEvents.AsNoTracking(), filter).OrderBy(e => e.Id).ToListAsync();
        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        bool json = string.Equals(format, "json", StringComparison.OrdinalIgnoreCase);

        await _events.LogAsync(SecurityEventTypes.LogExported, User.Identity?.Name, HttpContext.ClientIp(), HttpContext.UserAgent(),
            $"Format: {(json ? "JSON" : "CSV")}; wpisów: {events.Count}; filtr: {filter.Describe()}");

        if (json)
        {
            var options = new JsonSerializerOptions
            {
                WriteIndented = true,
                Encoder = JavaScriptEncoder.Create(UnicodeRanges.All)
            };
            var payload = events.Select(e => new
            {
                e.Id,
                CreatedAtUtc = DateTime.SpecifyKind(e.CreatedAt, DateTimeKind.Utc),
                e.Type,
                e.Result,
                User = e.Login,
                e.Target,
                e.IpAddress,
                Description = e.Details,
                e.UserAgent,
                e.Hash
            });
            var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, options);
            return File(bytes, "application/json", $"dziennik-zdarzen-{stamp}.json");
        }

        var sb = new StringBuilder();
        sb.AppendLine("Id;CzasUTC;Zdarzenie;Wynik;Uzytkownik;Cel;AdresIP;Opis;UserAgent;SkrotSHA512");
        foreach (var e in events)
        {
            sb.AppendLine(string.Join(';', new[]
            {
                e.Id.ToString(),
                DateTime.SpecifyKind(e.CreatedAt, DateTimeKind.Utc).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'"),
                e.Type, e.Result, e.Login, e.Target, e.IpAddress, e.Details, e.UserAgent, e.Hash
            }.Select(Csv)));
        }
        var csv = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(sb.ToString())).ToArray();   
        return File(csv, "text/csv; charset=utf-8", $"dziennik-zdarzen-{stamp}.csv");
    }

    [HttpPost]
    public async Task<IActionResult> Verify()
    {
        var report = await _integrity.VerifyAsync();

        await _events.LogAsync(SecurityEventTypes.LogVerified, User.Identity?.Name, HttpContext.ClientIp(), HttpContext.UserAgent(),
            report.IsIntact
                ? $"Dziennik nienaruszony; sprawdzono {report.CheckedEntries} wpisów"
                : $"WYKRYTO INGERENCJĘ ({report.Issues.Count} problemów); pierwszy: {report.Issues[0].Message}",
            result: report.IsIntact ? EventResults.Success : EventResults.Failure);

        if (!report.IsIntact)
            await _events.RaiseAlertAsync("INTEGRITY", "INTEGRITY:verify",
                $"Weryfikacja wykryła ingerencję w dziennik: {report.Issues.Count} problemów.", TimeSpan.FromMinutes(1));

        return View(report);
    }

    private static IQueryable<SecurityEvent> Apply(IQueryable<SecurityEvent> q, AuditFilter f)
    {
        if (!string.IsNullOrWhiteSpace(f.User))
        {
            var u = f.User.Trim().ToUpperInvariant();
            q = q.Where(e => (e.Login != null && e.Login.Contains(u)) || (e.Target != null && e.Target.Contains(u)));
        }
        if (!string.IsNullOrWhiteSpace(f.Type)) q = q.Where(e => e.Type == f.Type);
        if (!string.IsNullOrWhiteSpace(f.Result)) q = q.Where(e => e.Result == f.Result);
        if (f.From.HasValue)
        {
            var fromUtc = DateTime.SpecifyKind(f.From.Value.Date, DateTimeKind.Local).ToUniversalTime();
            q = q.Where(e => e.CreatedAt >= fromUtc);
        }
        if (f.To.HasValue)
        {
            var toUtc = DateTime.SpecifyKind(f.To.Value.Date.AddDays(1), DateTimeKind.Local).ToUniversalTime();
            q = q.Where(e => e.CreatedAt < toUtc);
        }
        return q;
    }

    private static string Csv(string? value)
    {
        value ??= "";
        if (value.Length > 0 && "=+-@\t\r".Contains(value[0])) value = "'" + value;
        return "\"" + value.Replace("\"", "\"\"") + "\"";
    }
}