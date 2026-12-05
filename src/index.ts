// src/index.ts
import { Env } from "./types";
import { TunnelRoom } from "./tunnelRoom";
import { validateIdentifier, resolveNewShardKey, resolveConnectShardKey } from "./utils/fido";
import { createError } from "./utils/response";
import { withExponentialBackoff } from "./utils/retry";

// Export the Durable Object class so the Cloudflare Workers runtime can discover, bind, and instantiate it.
export { TunnelRoom };

export default {
    /**
     * Route validated FIDO caBLE WebSocket upgrades to their target Durable Object shard at the stateless edge.
     */
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        // Reject non-GET methods (including OPTIONS) because RFC 6455 WebSocket upgrades strictly require GET.
        if (request.method !== "GET") {
            return createError("Method Not Allowed", 405);
        }

        // Require RFC 6455 Upgrade and CTAP 2.3 §11.5.1.1.1 / PXP v1.0 §6.1.1 "fido.cable" subprotocol before waking a Durable Object.
        const upgradeHeader = request.headers.get("Upgrade") || "";
        const isWebSocketUpgrade = upgradeHeader.toLowerCase().split(",").map(s => s.trim()).includes("websocket");
        if (!isWebSocketUpgrade) {
            return createError("Expected Upgrade: websocket", 426);
        }

        const protocols = request.headers.get("Sec-WebSocket-Protocol") || "";
        const hasFidoCable = protocols.split(",").map(p => p.trim()).includes("fido.cable");
        if (!hasFidoCable) {
            return createError("Forbidden: Invalid WebSocket Protocol", 403);
        }

        const url = new URL(request.url);
        const path = url.pathname;

        // Enforce strict prefix matching because caBLEv2 / PXP requires pre-derived identifiers in all tunnel paths.
        const isNew = path.startsWith("/cable/new/");
        const isConnect = path.startsWith("/cable/connect/");
        const isContact = path.startsWith("/cable/contact/");

        if (!isNew && !isConnect && !isContact) {
            return createError("Not Found: Invalid FIDO endpoint", 404);
        }

        // Return 410 Gone on state-assisted transactions per CTAP 2.3 §11.5.2 / PXP v1.0 §5.3.2 so clients evict stale linking data and fall back to QR flows.
        if (isContact) {
            return createError("Gone: State-assisted transactions are not supported", 410);
        }

        // Split without filtering empty segments so double or trailing slashes fail strict path segment checks.
        const parts = path.split("/");

        let identifier: string;
        let routingId = "";

        if (isConnect) {
            // Require exact "/cable/connect/<routing_id>/<tunnel_id>" structure per CTAP 2.3 §11.5.1.1.1 / PXP v1.0 §6.1.1.
            if (parts.length !== 5) {
                return createError("Bad Request: Malformed connect URL", 400);
            }

            routingId = parts[3];
            if (!/^[a-f0-9]{6}$/.test(routingId)) {
                return createError("Bad Request: Invalid Routing ID format", 400);
            }

            identifier = parts[4];
        } else {
            // Require exact "/cable/new/<tunnel_id>" structure per the Chromium caBLEv2 CMHD allocation convention to reject malformed paths at the edge.
            if (parts.length !== 4) {
                return createError("Bad Request: Malformed URL path", 400);
            }
            identifier = parts[3];
        }

        // Validate identifier format at the Worker tier to avoid billed Durable Object requests on malformed upgrades.
        if (!validateIdentifier(identifier, isContact)) {
            return createError("Bad Request: Invalid Identifier format", 400);
        }

        // Route upgrades to a single warm per-colo Durable Object shard encoded in the 24-bit routing ID to eliminate cold global coordination.
        const namespaceKey = isConnect
            ? resolveConnectShardKey(routingId)
            : resolveNewShardKey(request.cf?.colo);
        if (namespaceKey === null) {
            return createError("Not Found: Tunnel is not active", 404);
        }

        const doId = env.TUNNEL_ROOM.idFromName(namespaceKey);

        try {
            // Return the Durable Object response directly to preserve WebSocket hibernation context.
            return await withExponentialBackoff(async () => {
                // Recreate the stub on each retry because a DurableObjectStub must not be reused after throwing an exception.
                const stub = env.TUNNEL_ROOM.get(doId);
                return await stub.fetch(request);
            });
        } catch (error) {
            console.error(`Gateway failed to forward request to DO [${namespaceKey}]:`, error);
            // Sanitize stack traces to avoid leaking internal system details.
            return createError("Service Unavailable: Tunnel creation failed", 503);
        }
    },
};