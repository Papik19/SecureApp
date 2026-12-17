namespace SecureApp.Security;

public static class Perm
{
    public const string ArticlesRead = "articles.read";
    public const string ArticlesCreate = "articles.create";
    public const string ArticlesEditAll = "articles.edit_all";
    public const string ArticlesPublish = "articles.publish";
    public const string ArticlesDelete = "articles.delete";
    public const string ReportsView = "reports.view";
    public const string UsersManage = "users.manage";
    public const string SettingsManage = "settings.manage";
    public const string SecurityLogView = "security.log";

    public static readonly (string Code, string Description)[] All =
    {
        (ArticlesRead, "Przeglądanie opublikowanych artykułów"),
        (ArticlesCreate, "Tworzenie szkiców i edycja własnych, nieopublikowanych artykułów"),
        (ArticlesEditAll, "Edycja wszystkich artykułów (także cudzych i opublikowanych)"),
        (ArticlesPublish, "Publikowanie i wycofywanie artykułów"),
        (ArticlesDelete, "Usuwanie artykułów"),
        (ReportsView, "Podgląd raportów i statystyk"),
        (UsersManage, "Zarządzanie kontami użytkowników"),
        (SettingsManage, "Zarządzanie ustawieniami bezpieczeństwa i słownikiem zakazanych słów"),
        (SecurityLogView, "Dziennik zdarzeń: przegląd, eksport, weryfikacja integralności; alerty; blokady logowania"),
    };
}

public static class RoleNames
{
    public const string Administrator = "Administrator";
    public const string Kierownik = "Kierownik";
    public const string Redaktor = "Redaktor";
    public const string Pracownik = "Pracownik";
    public const string Czytelnik = "Czytelnik";

    public static readonly Dictionary<string, (string Description, string[] Permissions)> Matrix = new()
    {
        [Administrator] = ("Zarządzanie kontami i ustawieniami bezpieczeństwa (bez dostępu do treści)",
            new[] { Perm.UsersManage, Perm.SettingsManage, Perm.SecurityLogView }),
        [Kierownik] = ("Nadzór nad treścią: publikacja, usuwanie, raporty",
            new[] { Perm.ArticlesRead, Perm.ArticlesPublish, Perm.ArticlesDelete, Perm.ReportsView }),
        [Redaktor] = ("Tworzenie i redagowanie wszystkich artykułów, publikacja",
            new[] { Perm.ArticlesRead, Perm.ArticlesCreate, Perm.ArticlesEditAll, Perm.ArticlesPublish }),
        [Pracownik] = ("Tworzenie własnych szkiców artykułów",
            new[] { Perm.ArticlesRead, Perm.ArticlesCreate }),
        [Czytelnik] = ("Tylko odczyt opublikowanych artykułów",
            new[] { Perm.ArticlesRead }),
    };
}

public static class AuthSchemes
{
    public const string Main = "Cookies";
    public const string TwoFactor = "TwoFactor"; 
}