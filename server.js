"use strict";

const express = require("express");
const favicon = require("serve-favicon");
const bodyParser = require("body-parser");
const session = require("express-session");
// const csrf = require('csurf');
const consolidate = require("consolidate"); // Templating library adapter for Express
const swig = require("swig");
const helmet = require("helmet");
const MongoClient = require("mongodb").MongoClient; // Driver for connecting to MongoDB
const http = require("http");
const { marked } = require("marked"); // marked >= 4: export con nombre
//const nosniff = require('dont-sniff-mimetype');
const app = express(); // Web framework to handle routing requests
const routes = require("./app/routes");
const { port, db } = require("./config/config"); // Application config properties
let { cookieSecret } = require("./config/config");

// Fail closed: en produccion el secreto de sesion es obligatorio y viene del entorno (ASVS V13.3)
if (!cookieSecret) {
    if (process.env.NODE_ENV === "production") {
        console.error("Falta SESSION_SECRET: la aplicacion no arranca sin secreto de sesion");
        process.exit(1);
    }
    cookieSecret = require("crypto").randomBytes(32).toString("hex");
    console.warn("SESSION_SECRET no definido: se usa uno aleatorio solo para desarrollo");
}
/*
// Fix for A6-Sensitive Data Exposure
// Load keys for establishing secure HTTPS connection
const fs = require("fs");
const https = require("https");
const path = require("path");
const httpsOptions = {
    key: fs.readFileSync(path.resolve(__dirname, "./artifacts/cert/server.key")),
    cert: fs.readFileSync(path.resolve(__dirname, "./artifacts/cert/server.crt"))
};
*/

MongoClient.connect(db, { useUnifiedTopology: true }, (err, client) => {
    if (err) {
        console.log("Error: DB: connect");
        console.log(err);
        process.exit(1);
    }
    // mongodb >= 3: el callback entrega MongoClient; la BD sale de la URI
    const db = client.db();
    console.log(`Connected to the database`);

    /*
    // Fix for A5 - Security MisConfig
    // TODO: Review the rest of helmet options, like "xssFilter"
    // Remove default x-powered-by response header
    app.disable("x-powered-by");

    // Prevent opening page in frame or iframe to protect from clickjacking
    app.use(helmet.frameguard()); //xframe deprecated

    // Prevents browser from caching and storing page
    app.use(helmet.noCache());

    // Allow loading resources only from white-listed domains
    app.use(helmet.contentSecurityPolicy()); //csp deprecated

    // Allow communication only on HTTPS
    app.use(helmet.hsts());

    // TODO: Add another vuln: https://github.com/helmetjs/helmet/issues/26
    // Enable XSS filter in IE (On by default)
    // app.use(helmet.iexss());
    // Now it should be used in hit way, but the README alerts that could be
    // dangerous, like specified in the issue.
    // app.use(helmet.xssFilter({ setOnOldIE: true }));

    // Forces browser to only use the Content-Type set in the response header instead of sniffing or guessing it
    app.use(nosniff());
    */

    // Correccion A02:2025 Security Misconfiguration: cabeceras de seguridad con helmet 8
    app.disable("x-powered-by"); // no revelar Express (ZAP 10037)
    app.use(helmet({
        contentSecurityPolicy: {
            useDefaults: true,
            directives: {
                "default-src": ["'self'"],
                "script-src": ["'self'"], // las vistas no tienen scripts inline
                // atributos style= en las paginas del tutorial: riesgo aceptado EXC-DAST-02 (issue #1)
                "style-src": ["'self'", "'unsafe-inline'"],
                "img-src": ["'self'", "data:"],
                "font-src": ["'self'"],
                "frame-src": ["https://www.youtube.com"], // videos del tutorial
                "frame-ancestors": ["'none'"], // anti-clickjacking (ZAP 10020)
                "form-action": ["'self'"],
                "object-src": ["'none'"],
                "base-uri": ["'none'"], // ASVS V3.4.3
                // la instancia es HTTP local: no forzar https en subrecursos
                "upgrade-insecure-requests": null
            }
        },
        crossOriginEmbedderPolicy: false, // los iframes de YouTube no envian CORP
        frameguard: { action: "deny" },
        referrerPolicy: { policy: "no-referrer" }
    }));
    app.use((req, res, next) => {
        // ZAP 10063: deshabilitar APIs del navegador que la app no usa
        res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
        next();
    });

    app.use(favicon(__dirname + "/app/assets/favicon.ico"));

    // Express middleware to populate "req.body" so we can access POST variables
    app.use(bodyParser.json());
    app.use(bodyParser.urlencoded({
        // Mandatory in Express v4
        extended: false
    }));

    // Enable session management using express middleware
    app.use(session({
        // genid: (req) => {
        //    return genuuid() // use UUIDs for session IDs
        //},
        secret: cookieSecret,
        // Both mandatory in Express v4
        saveUninitialized: true,
        resave: true,
        // Correccion T-SES-01: nombre generico (no delata Express) y cookie endurecida
        name: "sessionId",
        cookie: {
            httpOnly: true,
            sameSite: "lax", // ZAP 10054; mitiga parcialmente CSRF entre sitios
            secure: process.env.COOKIE_SECURE === "true", // true detras de HTTPS
            maxAge: 30 * 60 * 1000 // 30 minutos
        }

    }));

    /*
    // Fix for A8 - CSRF
    // Enable Express csrf protection
    app.use(csrf());
    // Make csrf token available in templates
    app.use((req, res, next) => {
        res.locals.csrftoken = req.csrfToken();
        next();
    });
    */

    // Register templating engine
    app.engine(".html", consolidate.swig);
    app.set("view engine", "html");
    app.set("views", `${__dirname}/app/views`);
    // Fix for A5 - Security MisConfig
    // TODO: make sure assets are declared before app.use(session())
    app.use(express.static(`${__dirname}/app/assets`));


    // Initializing marked library
    // Fix for A9 - Insecure Dependencies
    marked.setOptions({
        sanitize: true
    });
    app.locals.marked = marked;

    // Application routes
    routes(app, db);

    // Template system setup
    swig.setDefaults({
        // Correccion XSS (CWE-79): autoescape activado en todas las vistas
        autoescape: true
        /*
        // Fix for A3 - XSS, enable auto escaping
        autoescape: true // default value
        */
    });

    // Insecure HTTP connection
    http.createServer(app).listen(port, () => {
        console.log(`Express http server listening on port ${port}`);
    });

    /*
    // Fix for A6-Sensitive Data Exposure
    // Use secure HTTPS protocol
    https.createServer(httpsOptions, app).listen(port, () => {
        console.log(`Express http server listening on port ${port}`);
    });
    */

});
