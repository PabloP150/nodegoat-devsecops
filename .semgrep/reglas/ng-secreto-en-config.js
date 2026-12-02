module.exports = {
    port: 4000,
    // ruleid: ng-secreto-en-config
    cookieSecret: "valor_fijo_de_prueba",
    // ruleid: ng-secreto-en-config
    cryptoKey: "otro_valor_de_prueba",
    // ok: ng-secreto-en-config
    cryptoAlgo: "aes-256-gcm",
    // ok: ng-secreto-en-config
    sessionSecret: process.env.SESSION_SECRET,
    // ok: ng-secreto-en-config
    apiKey: ""
};
const cfg = {};
// ruleid: ng-secreto-en-config
cfg.zapApiKey = "valor_fijo_de_prueba";
