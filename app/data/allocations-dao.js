const UserDAO = require("./user-dao").UserDAO;

/* The AllocationsDAO must be constructed with a connected database object */
const AllocationsDAO = function(db){

    "use strict";

    /* If this constructor is called without the "new" operator, "this" points
     * to the global object. Log a warning and call it correctly. */
    if (false === (this instanceof AllocationsDAO)) {
        console.log("Warning: AllocationsDAO constructor called without 'new' operator");
        return new AllocationsDAO(db);
    }

    const allocationsCol = db.collection("allocations");
    const userDAO = new UserDAO(db);

    this.update = (userId, stocks, funds, bonds, callback) => {
        const parsedUserId = parseInt(userId);

        // Create allocations document
        const allocations = {
            userId: userId,
            stocks: stocks,
            funds: funds,
            bonds: bonds
        };

        allocationsCol.update({
            userId: parsedUserId
        }, allocations, {
            upsert: true
        }, err => {

            if (!err) {

                console.log("Updated allocations");

                userDAO.getUserById(userId, (err, user) => {

                    if (err) return callback(err, null);

                    // add user details
                    allocations.userId = userId;
                    allocations.userName = user.userName;
                    allocations.firstName = user.firstName;
                    allocations.lastName = user.lastName;

                    return callback(null, allocations);
                });
            }

            return callback(err, null);
        });
    };

    this.getByUserIdAndThreshold = (userId, threshold, callback) => {
        const parsedUserId = parseInt(userId);

        // Correccion A05:2025 Injection (NoSQL, CWE-943): sin $where. El umbral se valida como
        // entero 0-99 y se consulta con operadores de MongoDB, no con JavaScript concatenado.
        let criterio = { userId: parsedUserId };
        if (threshold !== undefined && threshold !== "") {
            if (!/^\d{1,2}$/.test(String(threshold))) {
                return callback("El umbral debe ser un entero entre 0 y 99", null);
            }
            criterio = { userId: parsedUserId, stocks: { $gt: parseInt(threshold, 10) } };
        }

        allocationsCol.find(criterio).toArray((err, allocations) => {
            if (err) return callback(err, null);
            if (!allocations.length) return callback("ERROR: No allocations found for the user", null);

            let doneCounter = 0;
            const userAllocations = [];

            allocations.forEach( alloc => {
                userDAO.getUserById(alloc.userId, (err, user) => {
                    if (err) return callback(err, null);

                    alloc.userName = user.userName;
                    alloc.firstName = user.firstName;
                    alloc.lastName = user.lastName;

                    doneCounter += 1;
                    userAllocations.push(alloc);

                    if (doneCounter === allocations.length) {
                        callback(null, userAllocations);
                    }
                });
            });
        });
    };

};

module.exports.AllocationsDAO = AllocationsDAO;

// DEMO de gate SAST (NO FUSIONAR): consulta con $where armada con texto del usuario.
// La regla propia ng-mongo-where debe bloquear este PR.
AllocationsDAO.prototype.buscarPorNotaInsegura = function (db, req, callback) {
    "use strict";
    return db.collection("allocations").find({ $where: `this.note == '${req.query.nota}'` }).toArray(callback);
};
