const _ = require("underscore");
const path = require("path");
const util = require("util");

const finalEnv = process.env.NODE_ENV || "development";

const allConf = require(path.resolve(__dirname + "/../config/env/all.js"));
const envConf = require(path.resolve(__dirname + "/../config/env/" + finalEnv.toLowerCase() + ".js")) || {};

const config = { ...allConf, ...envConf };

// No registrar secretos en los logs (CWE-532): se imprime la configuracion con los secretos redactados
const SECRETOS = ["cookieSecret", "cryptoKey"];
const visible = { ...config };
for (const k of SECRETOS) {
    if (visible[k]) {
        visible[k] = "[REDACTADO]";
    }
}
console.log(`Current Config:`);
console.log(util.inspect(visible, false, null));

module.exports = config;
