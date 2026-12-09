"""
SecureApp – moduł 2: skrypt symulujący bota atakującego formularz logowania.

UWAGA: testy wykonujemy WYŁĄCZNIE na własnej aplikacji uruchomionej lokalnie.

Uruchomienie (aplikacja musi działać):
    py tools\\bot_test.py https://127.0.0.1:7143

Scenariusze:
  S1  brute force bez rozwiązania CAPTCHA            -> oczekiwane: CAPTCHA
  S2  bot wypełnia ukryte pole-pułapkę (honeypot)     -> oczekiwane: odrzucenie, wpis "Pole-pułapka" w dzienniku
  S3  credential stuffing kontem-pułapką z "wycieku"  -> oczekiwane: odrzucenie + alert Canarytokens (e-mail)
  S4  brute force z "obejściem" CAPTCHA               -> oczekiwane: blokada konta na 15 min
  S5  password spraying (1 hasło, wiele loginów)      -> oczekiwane: blokada adresu IP

"Obejście" CAPTCHA w S2–S5 symuluje bota korzystającego z usługi rozwiązującej CAPTCHA:
skrypt wysyła token testowy Turnstile (XXXX.DUMMY.TOKEN.XXXX). Aplikacja przyjmie go tylko wtedy,
gdy działa na TESTOWYCH kluczach Turnstile. Na kluczach produkcyjnych wszystko zatrzyma CAPTCHA.
"""

import html
import re
import sys
import time
from collections import Counter

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE = (sys.argv[1] if len(sys.argv) > 1 else "https://127.0.0.1:7143").rstrip("/")
LOGIN_URL = BASE + "/Account/Login"
DUMMY_CAPTCHA_TOKEN = "XXXX.DUMMY.TOKEN.XXXX"
DELAY = 0.3 

COMMON_PASSWORDS = ["123456", "password", "qwerty123", "Haslo123!", "admin123",
                    "zaq1@WSX", "Polska2024!", "iloveyou"]
SPRAY_PASSWORD = "Haslo123!Haslo123"
SPRAY_LOGINS = ["kierownik1", "redaktor1", "redaktor2", "pracownik1", "pracownik2",
                "czytelnik1", "jan.kowalski", "anna.nowak", "test", "user1", "user2", "guest"]


MARKERS = [
    ("z Twojego adresu IP", "BLOKADA IP"),
    ("Konto tymczasowo zablokowane", "BLOKADA KONTA"),
    ("Weryfikacja CAPTCHA nie powiodła się", "CAPTCHA"),
    ("Konto jest zablokowane", "KONTO ZABLOKOWANE PRZEZ ADMINA"),
    ("Login lub hasło niepoprawne", "ODRZUCONO (login/hasło)"),
]

session = requests.Session()
session.verify = False  
session.headers["User-Agent"] = "SecureApp-BotTest/1.0 (python-requests)"


def classify(response):
    if response.status_code in (301, 302, 303):
        location = response.headers.get("Location", "")
        return "PRZEKIEROWANIE" if "Login" in location else "ZALOGOWANO"
    text = html.unescape(response.text)
    for marker, label in MARKERS:
        if marker in text:
            return label
    return f"INNA ODPOWIEDŹ (HTTP {response.status_code})"


def attempt(login, password, captcha_token=None, honeypot=None):
    page = session.get(LOGIN_URL, timeout=15)
    match = re.search(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"', page.text)
    if not match:
        return "BRAK FORMULARZA"
    data = {
        "Login": login,
        "Password": password,
        "__RequestVerificationToken": match.group(1),
    }
    if captcha_token:
        data["cf-turnstile-response"] = captcha_token
    if honeypot:
        data["Website"] = honeypot
    response = session.post(LOGIN_URL, data=data, allow_redirects=False, timeout=30)
    return classify(response)


def run(code, title, expected, tries):
    print(f"\n=== {code}: {title} ===")
    results = []
    for login, password, kwargs in tries:
        result = attempt(login, password, **kwargs)
        results.append(result)
        print(f"  {login:<14} {password:<20} -> {result}")
        time.sleep(DELAY)
    return {"code": code, "title": title, "expected": expected, "results": Counter(results)}


def main():
    print(f"Cel: {LOGIN_URL}")
    try:
        session.get(LOGIN_URL, timeout=10)
    except requests.RequestException as ex:
        print(f"Nie można połączyć się z aplikacją: {ex}")
        sys.exit(1)

    summary = [
        run("S1", "Brute force bez CAPTCHA (czytelnik2)", "CAPTCHA",
            [("czytelnik2", p, {}) for p in COMMON_PASSWORDS[:4]]),

        run("S2", "Bot wypełnia pole-pułapkę", "pole-pułapka",
            [("czytelnik2", p, {"captcha_token": DUMMY_CAPTCHA_TOKEN, "honeypot": "http://spam.example"})
             for p in COMMON_PASSWORDS[:3]]),

        run("S3", "Credential stuffing kontem-pułapką", "konto-pułapka + alert Canarytokens",
            [("administrator", "Serwis#2024", {"captcha_token": DUMMY_CAPTCHA_TOKEN})]),

        run("S4", "Brute force z obejściem CAPTCHA (czytelnik2)", "blokada konta",
            [("czytelnik2", p, {"captcha_token": DUMMY_CAPTCHA_TOKEN}) for p in COMMON_PASSWORDS[:7]]),

        run("S5", "Password spraying z jednego IP", "blokada adresu IP",
            [(login, SPRAY_PASSWORD, {"captcha_token": DUMMY_CAPTCHA_TOKEN}) for login in SPRAY_LOGINS]),
    ]

    print("\n" + "=" * 100)
    print("ZESTAWIENIE")
    print("=" * 100)
    print(f"{'Scen.':<6}{'Atak':<46}{'Oczekiwane zabezpieczenie':<36}Wyniki")
    print("-" * 100)
    for s in summary:
        results = ", ".join(f"{k} x{v}" for k, v in s["results"].items())
        print(f"{s['code']:<6}{s['title']:<46}{s['expected']:<36}{results}")
    print("-" * 100)

    total = Counter()
    for s in summary:
        total.update(s["results"])
    print(f"Udanych logowań bota: {total.get('ZALOGOWANO', 0)}")
    print("Szczegóły (który mechanizm zadziałał przy każdej próbie) – panel Bezpieczeństwo w aplikacji.")
    if summary[3]["results"].get("CAPTCHA", 0) == sum(summary[3]["results"].values()):
        print("Uwaga: aplikacja działa na produkcyjnych kluczach Turnstile – token testowy bota został odrzucony,")
        print("więc w S2–S5 zatrzymała go już CAPTCHA (to poprawne zachowanie).")


if __name__ == "__main__":
    main()