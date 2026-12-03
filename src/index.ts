// src/index.ts
import { Env } from "./types";
import { TunnelRoom } from "./tunnelRoom";
import { validateIdentifier } from "./utils/fido";
import { createError } from "./utils/response";
import { withExponentialBackoff } from "./utils/retry";

// Export the Durable Object class so the Cloudflare Workers runtime can discover, bind, and instantiate it.
export { TunnelRoom };

export default {
    /**
     * Route validated FIDO caBLE WebSocket upgrades to their target Durable Object room at the stateless edge.
     */
    async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        // Reject non-GET methods (including OPTIONS) because RFC 6455 WebSocket upgrades strictly require GET.
        if (request.method !== "GET") {
            return createError("Method Not Allowed", 405);
        }

        // Strict WebSocket upgrade headers validation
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

        // Endpoint and route analysis
        const url = new URL(request.url);
        const path = url.pathname;
        
        // Enforce strict prefix matching because CTAP 2.3 requires pre-derived identifiers in all tunnel paths.
        const isNew = path.startsWith("/cable/new/");
        const isConnect = path.startsWith("/cable/connect/");
        const isContact = path.startsWith("/cable/contact/"); 

        if (!isNew && !isConnect && !isContact) {
            return createError("Not Found: Invalid FIDO endpoint", 404);
        }

        // Return 410 Gone on state-assisted transactions per CTAP 2.3 Section 11.5.2 so clients evict stale linking data and fall back to QR-initiated flows.
        if (isContact) {
            return createError("Gone: State-assisted transactions are not supported", 410);
        }

        // Split without filtering empty segments so double or trailing slashes fail strict CTAP 2.3 path checks.
        const parts = path.split("/");

        let identifier: string;

        if (isConnect) {
            // Require exact "/cable/connect/<routing_id>/<tunnel_id>" structure per CTAP 2.3 Section 11.5.1.1.1.
            if (parts.length !== 5) {
                return createError("Bad Request: Malformed connect URL", 400);
            }

            const routingId = parts[3];
            if (!/^[a-f0-9]{6}$/.test(routingId)) {
                return createError("Bad Request: Invalid Routing ID format", 400);
            }
            
            identifier = parts[4];
        } else {
            // Require exact "/cable/new/<tunnel_id>" structure to reject malformed paths at the stateless edge.
            if (parts.length !== 4) {
                return createError("Bad Request: Malformed URL path", 400);
            }
            identifier = parts[3];
        }

        // Strict identifier format validation to defend against path traversal or injection.
        if (!validateIdentifier(identifier, isContact)) {
            return createError("Bad Request: Invalid Identifier format", 400);
        }

        // Map request to a unique Durable Object instance.
        const namespaceKey = `tunnel:${identifier}`;
        const doId = env.TUNNEL_ROOM.idFromName(namespaceKey);

        // Forward request with exponential backoff retries.
        try {
            // Return the Durable Object response directly to preserve WebSocket hibernation context.
            return await withExponentialBackoff(async () => {
                // Fetch a fresh stub on retry to prevent stale connection errors.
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