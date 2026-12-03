using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Models;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;


[RequirePermission(Perm.ArticlesRead)]
public class ArticlesController : Controller
{
    private readonly AppDbContext _db;
    private readonly IPermissionService _permissions;

    public ArticlesController(AppDbContext db, IPermissionService permissions)
    {
        _db = db;
        _permissions = permissions;
    }

    public static bool CanSeeDrafts(IReadOnlyCollection<string> p) =>
        p.Contains(Perm.ArticlesEditAll) || p.Contains(Perm.ArticlesPublish);

    public static bool CanEdit(Article a, IReadOnlyCollection<string> p, int userId) =>
        p.Contains(Perm.ArticlesEditAll) ||
        (p.Contains(Perm.ArticlesCreate) && a.AuthorId == userId && !a.IsPublished);

    public async Task<IActionResult> Index()
    {
        int userId = User.GetUserId()!.Value;
        bool drafts = CanSeeDrafts(await _permissions.GetAsync(User));

        var list = await _db.Articles.Include(a => a.Author)
            .Where(a => a.IsPublished || drafts || a.AuthorId == userId)
            .OrderByDescending(a => a.UpdatedAt)
            .ToListAsync();
        return View(list);
    }

    public async Task<IActionResult> Details(int id)
    {
        int userId = User.GetUserId()!.Value;
        var perms = await _permissions.GetAsync(User);
        var article = await _db.Articles.Include(a => a.Author).FirstOrDefaultAsync(a => a.Id == id);
        if (article == null) return NotFound();
        if (!article.IsPublished && !CanSeeDrafts(perms) && article.AuthorId != userId) return Forbid();
        return View(article);
    }

    [HttpGet, RequirePermission(Perm.ArticlesCreate)]
    public IActionResult Create() => View("Form", new ArticleFormViewModel());

    [HttpPost, RequirePermission(Perm.ArticlesCreate)]
    public async Task<IActionResult> Create(ArticleFormViewModel model)
    {
        if (!ModelState.IsValid) return View("Form", model);

        var now = DateTime.UtcNow;
        var article = new Article
        {
            Title = model.Title.Trim(),
            Content = model.Content.Trim(),
            AuthorId = User.GetUserId(),
            CreatedAt = now,
            UpdatedAt = now
        };
        _db.Articles.Add(article);
        await _db.SaveChangesAsync();

        TempData["Success"] = "Zapisano szkic artykułu.";
        return RedirectToAction(nameof(Details), new { id = article.Id });
    }

    [HttpGet]
    public async Task<IActionResult> Edit(int id)
    {
        var article = await _db.Articles.FindAsync(id);
        if (article == null) return NotFound();
        if (!CanEdit(article, await _permissions.GetAsync(User), User.GetUserId()!.Value)) return Forbid();

        return View("Form", new ArticleFormViewModel { Id = article.Id, Title = article.Title, Content = article.Content });
    }

    [HttpPost]
    public async Task<IActionResult> Edit(int id, ArticleFormViewModel model)
    {
        var article = await _db.Articles.FindAsync(id);
        if (article == null) return NotFound();
        if (!CanEdit(article, await _permissions.GetAsync(User), User.GetUserId()!.Value)) return Forbid();

        if (!ModelState.IsValid)
        {
            model.Id = id;
            return View("Form", model);
        }

        article.Title = model.Title.Trim();
        article.Content = model.Content.Trim();
        article.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        TempData["Success"] = "Zapisano zmiany.";
        return RedirectToAction(nameof(Details), new { id });
    }

    [HttpPost, RequirePermission(Perm.ArticlesPublish)]
    public async Task<IActionResult> TogglePublish(int id)
    {
        var article = await _db.Articles.FindAsync(id);
        if (article == null) return NotFound();

        article.IsPublished = !article.IsPublished;
        article.UpdatedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        TempData["Success"] = article.IsPublished ? "Artykuł opublikowany." : "Artykuł wycofany do szkiców.";
        return RedirectToAction(nameof(Details), new { id });
    }

    [HttpPost, RequirePermission(Perm.ArticlesDelete)]
    public async Task<IActionResult> Delete(int id)
    {
        var article = await _db.Articles.FindAsync(id);
        if (article == null) return NotFound();

        _db.Articles.Remove(article);
        await _db.SaveChangesAsync();

        TempData["Success"] = "Artykuł usunięty.";
        return RedirectToAction(nameof(Index));
    }
}