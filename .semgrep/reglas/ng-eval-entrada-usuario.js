function handler(req, res) {
    // ruleid: ng-eval-entrada-usuario
    const preTax = eval(req.body.preTax);
    const x = req.query.x;
    // ruleid: ng-eval-entrada-usuario
    const f = new Function("return " + x);
    // ok: ng-eval-entrada-usuario
    const roth = parseInt(req.body.roth, 10);
    // ok: ng-eval-entrada-usuario
    const safe = eval("1 + 1");
    // ok: ng-eval-entrada-usuario
    const y = eval(parseInt(req.body.afterTax, 10));
    return [preTax, f, roth, safe, y];
}
