using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;

namespace SecureApp.Security;

public record IntegrityIssue(int? EntryId, string Message);

public class IntegrityReport
{
    public bool IsIntact => Issues.Count == 0;
    public int CheckedEntries { get; set; }
    public int? FirstId { get; set; }
    public int? LastId { get; set; }
    public string? LastHash { get; set; }
    public AuditAnchor? Anchor { get; set; }
    public List<IntegrityIssue> Issues { get; set; } = new();
    public DateTime CheckedAtUtc { get; set; }
    public long DurationMs { get; set; }
}

public class AuditIntegrityService
{
    private readonly AppDbContext _db;
    private readonly AuditAnchorStore _anchor;

    public AuditIntegrityService(AppDbContext db, AuditAnchorStore anchor)
    {
        _db = db;
        _anchor = anchor;
    }

    public async Task<IntegrityReport> VerifyAsync()
    {
        var sw = Stopwatch.StartNew();
        var report = new IntegrityReport { CheckedAtUtc = DateTime.UtcNow };

        await AuditChain.Gate.WaitAsync();  
        try
        {
            var entries = await _db.SecurityEvents.AsNoTracking().OrderBy(e => e.Id).ToListAsync();
            string previousHash = AuditChain.Genesis;
            int previousId = 0;

            foreach (var e in entries)
            {
                report.CheckedEntries++;
                report.FirstId ??= e.Id;

                bool gap = e.Id != previousId + 1;
                if (gap)
                {
                    int missing = e.Id - previousId - 1;
                    report.Issues.Add(new IntegrityIssue(e.Id, missing == 1
                        ? $"Brak wpisu #{previousId + 1} – wpis został usunięty (łańcuch przerwany przed wpisem #{e.Id})."
                        : $"Brak wpisów #{previousId + 1}–#{e.Id - 1} – usunięto {missing} wpisów (łańcuch przerwany przed wpisem #{e.Id})."));
                }

                if (string.IsNullOrEmpty(e.Hash))
                {
                    report.Issues.Add(new IntegrityIssue(e.Id, $"Wpis #{e.Id} nie ma skrótu."));
                }
                else if (!gap)
                {
                    var expected = AuditChain.ComputeHash(e, previousHash);
                    if (!string.Equals(expected, e.Hash, StringComparison.OrdinalIgnoreCase))
                    {
                        report.Issues.Add(new IntegrityIssue(e.Id,
                            $"Wpis #{e.Id}: treść nie zgadza się ze skrótem – wpis został zmieniony " +
                            $"(albo zmieniono wpis #{previousId} i przeliczono jego skrót)."));
                    }
                }

                previousHash = e.Hash ?? previousHash;
                previousId = e.Id;
            }

            report.LastId = entries.Count > 0 ? previousId : null;
            report.LastHash = entries.Count > 0 ? previousHash : null;

            var anchor = _anchor.Read();
            report.Anchor = anchor;
            if (anchor == null)
            {
                report.Issues.Add(new IntegrityIssue(null,
                    "Brak pliku kotwicy – nie da się sprawdzić, czy usunięto wpisy z końca dziennika."));
            }
            else if (anchor.LastId > previousId)
            {
                report.Issues.Add(new IntegrityIssue(null,
                    $"Usunięto wpisy z końca dziennika: #{previousId + 1}–#{anchor.LastId} (kotwica wskazuje ostatni wpis #{anchor.LastId})."));
            }
            else if (anchor.LastId == previousId && !string.Equals(anchor.LastHash, previousHash, StringComparison.OrdinalIgnoreCase))
            {
                report.Issues.Add(new IntegrityIssue(previousId,
                    $"Skrót ostatniego wpisu #{previousId} nie zgadza się z kotwicą – wpis został zmieniony razem ze skrótem."));
            }
        }
        finally
        {
            AuditChain.Gate.Release();
        }

        report.DurationMs = sw.ElapsedMilliseconds;
        return report;
    }

    public async Task<int> InitializeAsync()
    {
        int sealedCount = 0;
        await AuditChain.Gate.WaitAsync();
        try
        {
            var unsealed = await _db.SecurityEvents.Where(e => e.Hash == null).OrderBy(e => e.Id).ToListAsync();
            if (unsealed.Count > 0)
            {
                int firstId = unsealed[0].Id;
                var previous = await _db.SecurityEvents.AsNoTracking()
                    .Where(e => e.Hash != null && e.Id < firstId)
                    .OrderByDescending(e => e.Id)
                    .Select(e => e.Hash)
                    .FirstOrDefaultAsync();
                string previousHash = previous ?? AuditChain.Genesis;

                foreach (var e in unsealed)
                {
                    if (string.IsNullOrEmpty(e.Result)) e.Result = SecurityEventTypes.DefaultResult(e.Type);
                    e.Hash = AuditChain.ComputeHash(e, previousHash);
                    previousHash = e.Hash;
                }
                await _db.SaveChangesAsync();
                sealedCount = unsealed.Count;
            }
            
            await _db.Database.ExecuteSqlRawAsync(
                "CREATE TRIGGER IF NOT EXISTS trg_security_events_no_update " +
                "BEFORE UPDATE ON SecurityEvents WHEN OLD.Hash IS NOT NULL " +
                "BEGIN SELECT RAISE(ABORT, 'Dziennik zdarzen jest tylko do dopisywania'); END;");
            await _db.Database.ExecuteSqlRawAsync(
                "CREATE TRIGGER IF NOT EXISTS trg_security_events_no_delete " +
                "BEFORE DELETE ON SecurityEvents " +
                "BEGIN SELECT RAISE(ABORT, 'Dziennik zdarzen jest tylko do dopisywania'); END;");

            if (_anchor.Read() == null)
            {
                var last = await _db.SecurityEvents.AsNoTracking()
                    .OrderByDescending(e => e.Id)
                    .Select(e => new { e.Id, e.Hash })
                    .FirstOrDefaultAsync();
                if (last?.Hash != null) _anchor.Write(last.Id, last.Hash);
            }
        }
        finally
        {
            AuditChain.Gate.Release();
        }
        return sealedCount;
    }
}