const needle = require("needle");
const BASE = "https://finance.example.com/quote?q=";
function displayResearch(req, res) {
    const url = req.query.url + req.query.symbol;
    // ruleid: ng-ssrf-url-usuario
    needle.get(url, (e, r, body) => res.end());
    // ok: ng-ssrf-url-usuario
    needle.get(BASE + "AAPL", (e, r, body) => res.end());
    // ok: ng-ssrf-url-usuario
    needle.get(BASE, { headers: { "x-symbol": req.query.symbol } }, () => res.end());
    // ok: ng-ssrf-url-usuario
    needle.get(BASE + encodeURIComponent(req.query.symbol), () => res.end());
    // ruleid: ng-ssrf-url-usuario
    needle.get(BASE + req.query.symbol, () => res.end());
}
