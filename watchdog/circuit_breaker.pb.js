/// <reference path="../pb_data/types.d.ts" />

// Internal authenticated circuit-breaker endpoint for laptc.cloud SRE Watchdog v3.2+.
// Receives WATCHDOG_AUTH_TOKEN exclusively via /etc/laptc/watchdog_token.env (least privilege).
routerAdd("POST", "/api/internal/circuit-breaker", (e) => {
    const expected = ($os.getenv("WATCHDOG_AUTH_TOKEN") || "").trim();
    if (!expected) {
        return e.json(503, { error: "watchdog token not configured" });
    }

    const provided = (e.request.header.get("X-Watchdog-Token") || "").trim();
    if (!provided || provided.length !== expected.length) {
        return e.json(401, { error: "unauthorized" });
    }

    let diff = 0;
    for (let i = 0; i < expected.length; i++) {
        diff |= expected.charCodeAt(i) ^ provided.charCodeAt(i);
    }
    if (diff !== 0) {
        return e.json(401, { error: "unauthorized" });
    }

    const body = e.requestInfo().body || {};
    const blockKey = String(body.block_key || "").trim();
    if (!blockKey) {
        return e.json(400, { error: "missing block_key" });
    }
    const isMaintenance = Boolean(body.is_maintenance);

    try {
        const record = $app.findFirstRecordByData("project_blocks", "block_key", blockKey);
        record.set("is_maintenance", isMaintenance);
        $app.save(record);
        console.log("[Circuit Breaker Hook] Updated", blockKey, "is_maintenance =", isMaintenance);
        return e.json(200, {
            ok: true,
            block_key: blockKey,
            is_maintenance: isMaintenance,
        });
    } catch (err) {
        console.log("[Circuit Breaker Hook Error]", blockKey, err);
        return e.json(404, { error: "block_key not found" });
    }
});
