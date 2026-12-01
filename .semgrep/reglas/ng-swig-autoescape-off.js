const swig = require("swig");
// ruleid: ng-swig-autoescape-off
swig.setDefaults({ autoescape: false });
// ruleid: ng-swig-autoescape-off
const s = new swig.Swig({ cache: false, autoescape: false });
// ok: ng-swig-autoescape-off
swig.setDefaults({ autoescape: true });
// ok: ng-swig-autoescape-off
swig.setDefaults({ cache: "memory" });
