using System.Security.Cryptography;

namespace SecureApp.Security;

public static class OneTimePasswordGenerator
{
    public static readonly TimeSpan Validity = TimeSpan.FromHours(12);

    private static readonly string[] Words =
    {
        "agrafka", "akwarium", "ananas", "autobus", "balkon", "banan", "bateria", "beczka",
        "biurko", "bluza", "bocian", "budzik", "cebula", "cukier", "cytryna", "czapka",
        "delfin", "deszcz", "dynia", "dywan", "foka", "fontanna", "gitara", "globus",
        "gruszka", "guzik", "hamak", "herbata", "indyk", "jogurt", "kajak", "kaktus",
        "kalafior", "kanapa", "kangur", "kapelusz", "karton", "kasztan", "kawa", "klucz",
        "kogut", "kompas", "komin", "korona", "kostka", "koza", "kredka", "krokodyl",
        "krowa", "kubek", "lampa", "latarka", "lizak", "magnes", "malina", "mapa",
        "marchew", "mikser", "mleko", "motyl", "namiot", "okno", "okulary", "orzech",
        "owca", "papuga", "parasol", "pianino", "pilot", "pingwin", "pizza", "plecak",
        "pomidor", "portfel", "ptak", "puzzle", "rakieta", "ramka", "robot", "rower",
        "ryba", "rzeka", "samolot", "siatka", "skrzynia", "sowa", "statek", "szachy",
        "szafa", "szalik", "sznurek", "tablica", "talerz", "telefon", "traktor", "tulipan",
        "tygrys", "walizka", "wazon", "widelec", "wiadro", "wieloryb", "winogrono", "wulkan",
        "zamek", "zebra", "zegar", "zupa"
    };

    public static string Generate()
    {
        var words = Enumerable.Range(0, 3).Select(_ => Words[RandomNumberGenerator.GetInt32(Words.Length)]);
        int digits = RandomNumberGenerator.GetInt32(0, 100);
        return string.Join("-", words) + "-" + digits.ToString("D2");
    }
}