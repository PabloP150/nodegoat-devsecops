// default app configuration
const port = process.env.PORT || 4000;
let db = process.env.MONGODB_URI || "mongodb://localhost:27017/nodegoat";

module.exports = {
    port,
    db,
    // Secretos fuera del codigo (ASVS V13.3): vienen del entorno (GitHub Secrets / .env fuera del repo).
    // server.js no arranca en produccion si falta SESSION_SECRET.
    cookieSecret: process.env.SESSION_SECRET,
    cryptoKey: process.env.CRYPTO_KEY,
    cryptoAlgo: "aes256",
    hostName: "localhost",
    environmentalScripts: []
};

