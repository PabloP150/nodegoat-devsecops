const DESTINOS_PERMITIDOS = { owasp: "https://owasp.org/www-project-top-ten/" };
function learn(req, res) {
    // ruleid: ng-open-redirect
    return res.redirect(req.query.url);
}
function learn2(req, res) {
    // ruleid: ng-open-redirect
    res.redirect(302, req.body.next);
}
function learn3(req, res) {
    const destino = DESTINOS_PERMITIDOS[req.query.url];
    if (!destino) return res.status(400).end();
    // ok: ng-open-redirect
    return res.redirect(destino);
}
function learn4(req, res) {
    // ok: ng-open-redirect
    return res.redirect("/dashboard");
}
