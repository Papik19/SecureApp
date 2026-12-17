using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Helpers;
using SecureApp.Models;
using SecureApp.Security;
using SecureApp.ViewModels;

namespace SecureApp.Controllers;

[RequirePermission(Perm.UsersManage)]
public class AdminController : Controller
{
    private readonly AppDbContext _db;
    private readonly PasswordService _passwords;
    private readonly SecurityEventLogger _events;

    public AdminController(AppDbContext db, PasswordService passwords, SecurityEventLogger events)
    {
        _db = db;
        _passwords = passwords;
        _events = events;
    }

    private Task LogAsync(string type, string target, string details) =>
        _events.LogAsync(type, User.Identity?.Name, HttpContext.ClientIp(), HttpContext.UserAgent(), details, target);

    public async Task<IActionResult> Users()
    {
        var users = await _db.Users.Include(u => u.Role)
            .OrderByDescending(u => u.IsSystemAccount).ThenBy(u => u.Login)
            .ToListAsync();
        return View(users);
    }

    [HttpGet]
    public async Task<IActionResult> CreateUser() =>
        View(await WithRolesAsync(new UserFormViewModel()));

    [HttpPost]
    public async Task<IActionResult> CreateUser(UserFormViewModel model)
    {
        model.Login = model.Login.Trim();
        var normalized = model.Login.ToUpperInvariant();

        if (await _db.Users.AnyAsync(u => u.NormalizedLogin == normalized))
            ModelState.AddModelError(nameof(model.Login), "Użytkownik o takim loginie już istnieje.");

        await ValidateRoleAsync(model.RoleId);
        if (!ModelState.IsValid) return View(await WithRolesAsync(model));

        var user = new User
        {
            Login = model.Login,
            NormalizedLogin = normalized,
            FirstName = model.FirstName.Trim(),
            LastName = model.LastName.Trim(),
            RoleId = model.RoleId,
            CreatedAt = DateTime.UtcNow
        };
        var otp = _passwords.SetOneTimePassword(user);
        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        var roleName = (await _db.Roles.FindAsync(user.RoleId))?.Name;
        await LogAsync(SecurityEventTypes.UserCreated, user.Login,
            $"Utworzono konto {user.FirstName} {user.LastName}, rola: {roleName}; nadano hasło jednorazowe");

        return OneTimePasswordView(user, otp, isReset: false);
    }

    [HttpGet]
    public async Task<IActionResult> EditUser(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();

        return View(await WithRolesAsync(new UserFormViewModel
        {
            Id = user.Id,
            Login = user.Login,
            FirstName = user.FirstName,
            LastName = user.LastName,
            RoleId = user.RoleId,
            IsSystemAccount = user.IsSystemAccount,
            IsBlocked = user.IsBlocked,
            TotpEnabled = user.TotpEnabled
        }));
    }

    [HttpPost]
    public async Task<IActionResult> EditUser(int id, UserFormViewModel model)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();

        ModelState.Remove(nameof(model.Login));  
        if (user.IsSystemAccount) ModelState.Remove(nameof(model.RoleId));  
        else await ValidateRoleAsync(model.RoleId);

        if (!ModelState.IsValid)
        {
            model.Id = user.Id;
            model.Login = user.Login;
            model.IsSystemAccount = user.IsSystemAccount;
            model.IsBlocked = user.IsBlocked;
            model.TotpEnabled = user.TotpEnabled;
            return View(await WithRolesAsync(model));
        }

        var oldName = $"{user.FirstName} {user.LastName}";
        int oldRoleId = user.RoleId;

        user.FirstName = model.FirstName.Trim();
        user.LastName = model.LastName.Trim();
        if (!user.IsSystemAccount) user.RoleId = model.RoleId; 
        await _db.SaveChangesAsync();

        var newName = $"{user.FirstName} {user.LastName}";
        if (newName != oldName)
            await LogAsync(SecurityEventTypes.UserUpdated, user.Login, $"Imię i nazwisko: {oldName} → {newName}");
        if (user.RoleId != oldRoleId)
        {
            var oldRole = (await _db.Roles.FindAsync(oldRoleId))?.Name;
            var newRole = (await _db.Roles.FindAsync(user.RoleId))?.Name;
            await LogAsync(SecurityEventTypes.RoleChanged, user.Login, $"Rola: {oldRole} → {newRole}");
        }

        TempData["Success"] = $"Zapisano zmiany użytkownika {user.Login}.";
        return RedirectToAction(nameof(Users));
    }


    [HttpPost]
    public async Task<IActionResult> ToggleBlock(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();
        if (user.IsSystemAccount) return Forbid();   

        user.IsBlocked = !user.IsBlocked;
        await _db.SaveChangesAsync();
        if (user.IsBlocked) await _db.RevokeSessionsAsync(user.Id);   

        await LogAsync(user.IsBlocked ? SecurityEventTypes.UserBlocked : SecurityEventTypes.UserUnblocked, user.Login,
            user.IsBlocked ? "Konto zablokowane, sesje zakończone" : "Konto odblokowane");

        TempData["Success"] = user.IsBlocked
            ? $"Zablokowano konto {user.Login} i zakończono jego sesje."
            : $"Odblokowano konto {user.Login}.";
        return RedirectToAction(nameof(Users));
    }

    [HttpPost]
    public async Task<IActionResult> DeleteUser(int id)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();
        if (user.IsSystemAccount) return Forbid();   

        var login = user.Login;
        var fullName = $"{user.FirstName} {user.LastName}";
        _db.Users.Remove(user);
        await _db.SaveChangesAsync();

        await LogAsync(SecurityEventTypes.UserDeleted, login, $"Usunięto konto {fullName}");

        TempData["Success"] = $"Usunięto użytkownika {login}.";
        return RedirectToAction(nameof(Users));
    }

    [HttpPost]
    public async Task<IActionResult> ResetPassword(int id, bool resetTwoFactor = false)
    {
        var user = await _db.Users.FindAsync(id);
        if (user == null) return NotFound();
        if (user.IsSystemAccount) return Forbid();   

        var otp = _passwords.SetOneTimePassword(user);
        if (resetTwoFactor)
        {
            user.TotpEnabled = false;
            user.TotpSecretProtected = null;
            user.TotpLastTimeStep = 0;
        }
        await _db.SaveChangesAsync();
        await _db.RevokeSessionsAsync(user.Id);

        await LogAsync(SecurityEventTypes.UserPasswordReset, user.Login,
            "Nadano nowe hasło jednorazowe" + (resetTwoFactor ? ", wyłączono 2FA" : ""));

        return OneTimePasswordView(user, otp, isReset: true);
    }

    private IActionResult OneTimePasswordView(User user, string otp, bool isReset) =>
        View("OneTimePassword", new OneTimePasswordViewModel
        {
            Login = user.Login,
            FullName = $"{user.FirstName} {user.LastName}",
            Password = otp,
            ExpiresAt = user.OneTimePasswordExpiresAt.ToLocalText(),
            IsReset = isReset
        });

    private async Task ValidateRoleAsync(int roleId)
    {
        var role = await _db.Roles.FindAsync(roleId);
        if (role == null)
            ModelState.AddModelError(nameof(UserFormViewModel.RoleId), "Wybierz rolę.");
        else if (role.Name == RoleNames.Administrator)
            ModelState.AddModelError(nameof(UserFormViewModel.RoleId), "Rola Administrator jest zarezerwowana dla stałego konta ADMIN.");
    }

    private async Task<UserFormViewModel> WithRolesAsync(UserFormViewModel model)
    {
        var roles = await _db.Roles.OrderBy(r => r.Id).ToListAsync();
        model.Roles = roles
            .Where(r => model.IsSystemAccount || r.Name != RoleNames.Administrator)
            .Select(r => new SelectListItem($"{r.Name} – {r.Description}", r.Id.ToString()))
            .ToList();
        return model;
    }
}