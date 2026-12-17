using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SecureApp.Data;
using SecureApp.Security;
bool resetAdmin = args.Contains("--reset-admin");
bool clearLocks = args.Contains("--clear-locks");
var builder = WebApplication.CreateBuilder(args.Where(a => a != "--reset-admin" && a != "--clear-locks").ToArray());

builder.Services.AddDbContext<AppDbContext>(o =>
    o.UseSqlite(builder.Configuration.GetConnectionString("Default")));

builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(builder.Environment.ContentRootPath, "keys")))
    .SetApplicationName("SecureApp");

builder.Services.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
builder.Services.AddSingleton<TotpService>();
builder.Services.AddScoped<PasswordService>();
builder.Services.AddScoped<IPermissionService, PermissionService>();
builder.Services.AddScoped<DbSeeder>();

builder.Services.AddScoped<SecurityEventLogger>();
builder.Services.Configure<CaptchaOptions>(builder.Configuration.GetSection("Captcha"));
builder.Services.AddScoped<LoginThrottleService>();
builder.Services.Configure<CanaryOptions>(builder.Configuration.GetSection("Canary"));
builder.Services.AddHttpClient<CaptchaService>(c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddHttpClient<CanaryService>(c => c.Timeout = TimeSpan.FromSeconds(5));

builder.Services.AddSingleton<AuditAnchorStore>();
builder.Services.AddScoped<AlertService>();
builder.Services.AddScoped<AuditIntegrityService>();

builder.Services.AddAuthentication(AuthSchemes.Main)
    .AddCookie(AuthSchemes.Main, o =>
    {
        o.Cookie.Name = "SecureApp.Auth";
        o.Cookie.HttpOnly = true;                          
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;    
        o.Cookie.SameSite = SameSiteMode.Strict;              
        o.LoginPath = "/Account/Login";
        o.LogoutPath = "/Account/Logout";
        o.AccessDeniedPath = "/Home/Error/403";
        o.ExpireTimeSpan = TimeSpan.FromHours(8);            
        o.SlidingExpiration = false;                           
        o.Events.OnValidatePrincipal = SessionCookieEvents.ValidateAsync;
        o.Events.OnRedirectToLogin = SessionCookieEvents.RedirectToLogin;
        o.Events.OnRedirectToAccessDenied = SessionCookieEvents.AccessDenied;
    })
    .AddCookie(AuthSchemes.TwoFactor, o =>
    {
        o.Cookie.Name = "SecureApp.2FA";
        o.Cookie.HttpOnly = true;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Cookie.SameSite = SameSiteMode.Strict;
        o.ExpireTimeSpan = TimeSpan.FromMinutes(5);
        o.LoginPath = "/Account/Login";
    });

builder.Services.AddAuthorization(o =>
{
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
});

builder.Services.AddControllersWithViews(o =>
{
    o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());   
    o.Filters.Add<MustChangePasswordFilter>();
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.Migrate();
    await scope.ServiceProvider.GetRequiredService<DbSeeder>().SeedAsync(resetAdmin);

    if (clearLocks)
    {
        int removed = await db.LoginThrottles.ExecuteDeleteAsync();
        Console.WriteLine($"Usuniêto blokady i liczniki logowania: {removed}");
    }

    int sealedCount = await scope.ServiceProvider.GetRequiredService<AuditIntegrityService>().InitializeAsync();
    if (sealedCount > 0)
        await scope.ServiceProvider.GetRequiredService<SecurityEventLogger>().LogAsync(
            SecurityEventTypes.AuditSealed, "SYSTEM", null, null,
            $"Zabezpieczono ³añcuchem SHA-512 {sealedCount} wpisów zapisanych przed modu³em 3");
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseStatusCodePagesWithReExecute("/Home/Error/{0}");
app.UseHttpsRedirection();
app.UseStaticFiles();

app.Use(async (context, next) =>
{
    var h = context.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["X-Frame-Options"] = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h["Cache-Control"] = "no-store";  

    h["Content-Security-Policy"] =
        "default-src 'self'; " +
        "script-src 'self' https://challenges.cloudflare.com https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; " +
        "frame-src https://challenges.cloudflare.com https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/; " +
        "style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'self'";
    await next();
});

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();