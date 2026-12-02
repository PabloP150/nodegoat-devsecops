function q(parsedUserId, threshold, col) {
    // ruleid: ng-mongo-where
    col.find({ $where: `this.userId == ${parsedUserId} && this.stocks > '${threshold}'` });
    // ruleid: ng-mongo-where
    col.find({ $where: "this.stocks > " + threshold });
    // ruleid: ng-mongo-where
    col.find({ "$where": threshold });
    // ok: ng-mongo-where
    col.find({ userId: parsedUserId, stocks: { $gt: parseInt(threshold, 10) } });
    // ok: ng-mongo-where
    col.find({ $where: "this.stocks > 10" });
}
