
(function () {
    const body = document.body;
    const minutes = parseInt(body.dataset.idleMinutes || "0", 10);
    if (!minutes) return;

    const timeoutUrl = body.dataset.timeoutUrl;
    const deadline = Date.now() + minutes * 60 * 1000;
    const label = document.getElementById("session-timer");

    function tick() {
        const left = Math.max(0, deadline - Date.now());
        if (label) {
            const m = Math.floor(left / 60000);
            const s = Math.floor((left % 60000) / 1000);
            label.textContent = "Sesja: " + m + ":" + String(s).padStart(2, "0");
        }
       
        if (Date.now() >= deadline + 3000) {
            window.location.href = timeoutUrl;
            return;
        }
        setTimeout(tick, 1000);
    }
    tick();
})();

// Moduł 2: odliczanie pozostałego czasu blokady logowania (elementy z atrybutem data-countdown-until)
(function () {
    const items = document.querySelectorAll("[data-countdown-until]");
    if (!items.length) return;

    function tick() {
        items.forEach(function (el) {
            const until = parseInt(el.dataset.countdownUntil, 10);
            const left = Math.max(0, until - Date.now());
            const m = Math.floor(left / 60000);
            const s = Math.floor((left % 60000) / 1000);
            el.textContent = left > 0 ? m + ":" + String(s).padStart(2, "0") : "0:00 – możesz spróbować ponownie";
        });
        setTimeout(tick, 1000);
    }
    tick();
})();


document.addEventListener("submit", function (e) {
    const message = e.target.dataset ? e.target.dataset.confirm : null;
    if (message && !window.confirm(message)) e.preventDefault();
});