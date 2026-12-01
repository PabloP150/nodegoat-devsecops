const ResearchDAO = require("../data/research-dao").ResearchDAO;
const needle = require("needle");
const {
    environmentalScripts
} = require("../../config/config");

const BASE_COTIZACIONES = "https://finance.yahoo.com/quote/";

function ResearchHandler(db) {
    "use strict";

    const researchDAO = new ResearchDAO(db);

    this.displayResearch = (req, res) => {

        // Correccion SSRF (CWE-918, A01:2025): el host ya no lo controla el usuario. La base es fija
        // y el simbolo se valida con lista blanca de caracteres y se codifica.
        if (req.query.symbol) {
            const simbolo = String(req.query.symbol);
            if (!/^[A-Za-z0-9.^-]{1,10}$/.test(simbolo)) {
                return res.status(400).send("Simbolo invalido");
            }
            const url = BASE_COTIZACIONES + encodeURIComponent(simbolo);
            // Timeout: una dependencia externa lenta no debe colgar la peticion (DoS)
            return needle.get(url, { "open_timeout": 5000, "response_timeout": 5000, "read_timeout": 5000 },
                (error, newResponse, body) => {
                    // text/plain: el HTML de un tercero no se interpreta en el origen de la app (XSS)
                    res.writeHead(error ? 502 : 200, {
                        "Content-Type": "text/plain; charset=utf-8"
                    });
                    res.write("The following is the stock information you requested.\n\n");
                    if (!error && body) {
                        res.write(String(body));
                    }
                    return res.end();
                });
        }

        return res.render("research", {
            environmentalScripts
        });
    };

}

module.exports = ResearchHandler;
