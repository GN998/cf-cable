// src/tunnelRoom.ts
import { DurableObject } from "cloudflare:workers";
import { Env, Role, DO_STATE_KEYS, DB_CONFIG } from "./types";
import { inferRole, validateFrame, generateRoutingId } from "./utils/fido";
import { createError } from "./utils/response";

interface SocketAttachment {
    relayedFrames: number;
    relayedBytes: number;
    sessionDeadline: number;
}

export class TunnelRoom extends DurableObject<Env> {
    private clientPayloadCache: string | null = null;

    /**
     * Short-circuit reciprocal close events during active teardown to avoid redundant storage reads.
     */
    private isSealing: boolean = false;

    constructor(ctx: DurableObjectState, env: Env) {
        super(ctx, env);
    }

    async fetch(request: Request): Promise<Response> {
        const url = new URL(request.url);
        const path = url.pathname;

        const isContact = path.startsWith("/cable/contact/");
        const isConnect = path.startsWith("/cable/connect/");
        const isNew = path.startsWith("/cable/new/");

        const clientPayload = request.headers.get("X-caBLE-Client-Payload");
        const hasClientPayload = clientPayload !== null;

        const role = inferRole(path, hasClientPayload);
        const peerRole: Role = role === "client" ? "authenticator" : "client";

        let activePeerSockets = this.ctx.getWebSockets(peerRole).filter(s => s.readyState === 1);
        let activeSameRoleSockets = this.ctx.getWebSockets(role).filter(s => s.readyState === 1);

        let now = Date.now();
        const anchorSocket = activePeerSockets[0] ?? activeSameRoleSockets[0];
        const anchorDeadline = (anchorSocket?.deserializeAttachment() as SocketAttachment | null)?.sessionDeadline;
        const hasExpiredPeer = activePeerSockets.length > 0 && anchorDeadline !== undefined && anchorDeadline <= now;

        // Seal an expired session before evaluating room guards when an overdue alarm has not fired yet, preventing split sessionDeadlines across peers.
        if (hasExpiredPeer) {
            await this.sealTunnel(1001, "FIDO Connection Lifetime Expired / Timeout");
            activePeerSockets = [];
            activeSameRoleSockets = [];
            now = Date.now();
        }

        // Reject orphaned "/cable/connect/" upgrades because the CMHD must allocate "/cable/new/" to obtain a routing ID before BLE advertising.
        if (isConnect && activePeerSockets.length === 0) {
            return createError("Not Found: Tunnel is not active", 404);
        }

        // Prevent duplicate upgrades from disrupting an active Noise session once both roles are paired.
        if (activePeerSockets.length > 0 && activeSameRoleSockets.length > 0) {
            return createError("Forbidden: Room is full", 403);
        }

        // Persist X-caBLE-Client-Payload on state-assisted initiation per CTAP 2.3 §11.5.2 / PXP v1.0 §5.3.2 so the CMHD can derive EID and PSK keys.
        if (isContact && hasClientPayload) {
            const normalizedPayload = clientPayload.toLowerCase();
            this.clientPayloadCache = normalizedPayload;
            await this.ctx.storage.put(DO_STATE_KEYS.CLIENT_PAYLOAD, normalizedPayload);
        }

        // Anchor an immutable session deadline across peer joins to prevent TTL extension without reading storage.
        const existingDeadline = hasExpiredPeer ? undefined : anchorDeadline;
        const hasValidAlarm = existingDeadline !== undefined && existingDeadline > now;
        const sessionDeadline = hasValidAlarm ? existingDeadline : now + DB_CONFIG.SESSION_TTL_MS;

        // Evict stale pre-pairing socket of the same role so QR re-scans recover cleanly.
        for (const sock of activeSameRoleSockets) {
            try {
                sock.close(1000, "Replaced by new connection session");
            } catch {}
        }

        this.isSealing = false;

        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);

        this.ctx.acceptWebSocket(server, [role]);
        server.serializeAttachment({ relayedFrames: 0, relayedBytes: 0, sessionDeadline });

        // Arm lifecycle alarm only when initializing a fresh room to avoid redundant billed row writes on peer join.
        if (!hasValidAlarm) {
            await this.ctx.storage.setAlarm(sessionDeadline);
        }

        const headers = new Headers();
        headers.set("Sec-WebSocket-Protocol", "fido.cable");

        if (isNew) {
            headers.set("X-Cable-Routing-Id", generateRoutingId());
        }

        // Forward cached client payload on state-assisted transactions so the authenticator can derive BLE proximity keys.
        if (isContact && role === "authenticator") {
            if (this.clientPayloadCache === null) {
                this.clientPayloadCache = (await this.ctx.storage.get<string>(DO_STATE_KEYS.CLIENT_PAYLOAD)) ?? null;
            }
            if (this.clientPayloadCache) {
                headers.set("X-caBLE-Client-Payload", this.clientPayloadCache);
            }
        }

        return new Response(null, { status: 101, webSocket: client, headers });
    }

    async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string) {
        // Drop in-flight frames once tunnel teardown has started while still relaying final frames coalesced with a peer Close frame.
        if (this.isSealing) return;

        const check = validateFrame(message);
        if (!check.valid) {
            if (ws.readyState === 1) {
                ws.close(check.code!, check.reason);
            }
            await this.sealTunnel(1001, "Peer protocol violation", ws);
            return;
        }

        // Track frame and byte totals in socket attachment to cap relay abuse across hibernation without billed storage writes.
        const attachment = ws.deserializeAttachment() as SocketAttachment | null;
        const currentFrames = (attachment?.relayedFrames ?? 0) + 1;
        const currentBytes = (attachment?.relayedBytes ?? 0) + (message as ArrayBuffer).byteLength;
        if (currentFrames > DB_CONFIG.MAX_RELAYED_FRAMES || currentBytes > DB_CONFIG.MAX_RELAYED_BYTES) {
            if (ws.readyState === 1) {
                const reason = currentFrames > DB_CONFIG.MAX_RELAYED_FRAMES
                    ? "Policy Violation: Maximum session frame limit exceeded"
                    : "Policy Violation: Maximum session byte limit exceeded";
                ws.close(1008, reason);
            }
            await this.sealTunnel(1001, "Peer policy violation", ws);
            return;
        }
        ws.serializeAttachment({
            relayedFrames: currentFrames,
            relayedBytes: currentBytes,
            sessionDeadline: attachment?.sessionDeadline ?? Date.now() + DB_CONFIG.SESSION_TTL_MS
        });

        const tags = this.ctx.getTags(ws);
        const myRole = (tags && tags.length > 0 ? tags[0] : "client") as Role;
        const targetRole: Role = myRole === "client" ? "authenticator" : "client";

        const peerSockets = this.ctx.getWebSockets(targetRole).filter(s => s.readyState === 1);

        // Tear down immediately when counterparty is absent because CTAP 2.3 Noise sessions cannot resume across disconnects.
        if (peerSockets.length === 0) {
            if (ws.readyState === 1) {
                ws.close(1001, "Peer disconnected");
            }
            await this.sealTunnel(1001, "Peer disconnected", ws);
            return;
        }

        for (const peer of peerSockets) {
            try {
                peer.send(message);
            } catch (error) {
                console.error("[caBLE] Failed to relay frame to peer:", error);
                if (ws.readyState === 1) {
                    ws.close(1001, "Peer disconnected");
                }
                await this.sealTunnel(1001, "Peer disconnected", ws);
                return;
            }
        }
    }

    async webSocketClose(ws: WebSocket, code: number, reason: string, wasClean: boolean) {
        try {
            // Propagate teardown before replying with close() so ws.deserializeAttachment() runs before the socket transitions to CLOSED.
            await this.handleDisconnect(ws, code, wasClean);
        } finally {
            // Reply to peer-initiated Close frames explicitly because hibernatable WebSockets stay CLOSING even with web_socket_auto_reply_to_close enabled.
            if (ws.readyState === 2) {
                // Omit reserved or out-of-range status codes (e.g., 1005) on outbound Close frames per RFC 6455.
                const isValidReplyCode =
                    code >= 1000 && code < 5000 &&
                    code !== 1004 && code !== 1005 && code !== 1006 && code !== 1015;
                try {
                    if (isValidReplyCode) {
                        ws.close(code, reason);
                    } else {
                        ws.close();
                    }
                } catch {}
            }
        }
    }

    async webSocketError(ws: WebSocket, _error: unknown) {
        await this.handleDisconnect(ws, 1006, false);
    }

    private async handleDisconnect(ws: WebSocket, code: number, wasClean: boolean) {
        if (this.isSealing) return;

        const tags = this.ctx.getTags(ws);
        if (!tags || tags.length === 0) return;

        const myRole = tags[0] as Role;

        // Ignore delayed close events from pre-pairing sockets replaced by an active session.
        const wsDeadline = (ws.deserializeAttachment() as SocketAttachment | null)?.sessionDeadline;
        const activeSameRoleSockets = this.ctx.getWebSockets(myRole).filter(s => s !== ws && s.readyState === 1);
        if (activeSameRoleSockets.length > 0) {
            return;
        }
        const activeOtherSockets = this.ctx.getWebSockets().filter(s => s !== ws && s.readyState === 1);
        // Skip teardown when a closing socket carries an older session deadline so stale disconnects cannot abort a newer session.
        if (wsDeadline !== undefined && activeOtherSockets.some(s => (s.deserializeAttachment() as SocketAttachment | null)?.sessionDeadline !== wsDeadline)) {
            return;
        }

        // Skip teardown when alarm was already purged across hibernation by a prior sealTunnel() call.
        const currentAlarm = await this.ctx.storage.getAlarm();
        if (currentAlarm === null) return;

        // Map clean empty close frames (1005) to 1000 to satisfy RFC 6455 close code constraints on outbound close.
        const closeCode = (code === 1000 || (code === 1005 && wasClean)) ? 1000 : 1001;
        const closeReason = closeCode === 1000 ? "Peer closed connection" : "Peer disconnected";
        await this.sealTunnel(closeCode, closeReason, ws);
    }

    async alarm() {
        await this.sealTunnel(1001, "FIDO Connection Lifetime Expired / Timeout");
    }

    private async sealTunnel(closeCode: number, closeReason: string, initiatorWs?: WebSocket) {
        this.isSealing = true;
        this.clientPayloadCache = null;

        for (const sock of this.ctx.getWebSockets()) {
            if (sock !== initiatorWs && sock.readyState === 1) {
                try {
                    sock.close(closeCode, closeReason);
                } catch {}
            }
        }

        // Atomically purge stored state and active alarms (delete_all_deletes_alarm default since 2026-02-24) for DO eviction.
        await this.ctx.storage.deleteAll();
    }
}