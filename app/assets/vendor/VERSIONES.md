# Librerías de front-end incluidas en el repositorio (vendored)

El SCA (Syft/Grype sobre `package-lock.json`) **no ve** estas librerías porque no se instalan con npm. Las detectó el DAST: ZAP 10003 "Vulnerable JS Library", con retire.js. Por eso se registran aquí con su versión y su hash SRI oficial, y se revisan en cada actualización.

| Archivo | Librería | Versión | Fuente | SRI oficial (verificado al descargar) |
|---|---|---|---|---|
| `jquery.min.js` | jQuery | 3.7.1 | https://code.jquery.com/jquery-3.7.1.min.js | `sha256-/JqT3SQfawRcv/BIHPThkBvs0OEvtFFmqPF/lYI/Cxo=` |
| `bootstrap/bootstrap.js` | Bootstrap JS (min) | 3.4.1 | https://cdn.jsdelivr.net/npm/bootstrap@3.4.1/dist/js/bootstrap.min.js | `sha384-aJ21OjlMXNL5UyIl/XNwTMqvzeRMZH2w8c5cRVpzpU8Y5bApTppSuUkhZXN0VxHd` |
| `bootstrap/bootstrap.css` | Bootstrap CSS (min) | 3.4.1 | https://cdn.jsdelivr.net/npm/bootstrap@3.4.1/dist/css/bootstrap.min.css | `sha384-HSMxcRTRxnN+Bdg0JdbxYKrThecOKuH5zCYotlSAcp1+c8xmyTe9GYg1l9a69psu` |

Antes de este cambio: jQuery 1.10.2 (CVE-2020-11023, CVE-2015-9251, CVE-2019-11358) y Bootstrap 3.0.0 (CVE-2019-8331, CVE-2018-14040/14042, CVE-2018-20676/20677).

**Riesgo residual:** Bootstrap 3 está fuera de soporte (EOL). La 3.4.1 sigue reportando CVE-2024-6485, en el plugin *button* (`data-loading-text`), y CVE-2025-1647, en el sanitizador de *popover*/*tooltip*. La app no usa el plugin *button*. Los popovers solo los crea bootstrap-tour, con texto fijo de `app/assets/js/tour/redirects-steps.js` y sin entrada del usuario. Por eso no son alcanzables: queda como riesgo aceptado EXC-DAST-03 (issue #1, vence 2027-03-31). El próximo paso es migrar a Bootstrap 5.
