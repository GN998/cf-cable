// src/tunnelRoom.ts
import { DurableObject } from "cloudflare:workers";
import { Env, Role, DO_STATE_KEYS, DB_CONFIG } from "./types";
import { inferRole, validateFrame, generateRoutingId } from "./utils/fido";
import { createError } from "./utils/response";

interface SocketAttachment {
    tunnelId: string;
    role: Role;
    isContact: boolean;
    relayedFrames: number;
    relayedBytes: number;
    sessionDeadline: number;
    sealed?: boolean;
}

/**
 * Snap shared shard alarm timestamps onto coarse time buckets to batch residual sweeps
 * and prevent per-tunnel alarm write amplification.
 */
function alignAlarmBucket(deadline: number): number {
    return Math.ceil(deadline / DB_CONFIG.ALARM_COALESCE_MS) * DB_CONFIG.ALARM_COALESCE_MS;
}

export class TunnelRoom extends DurableObject<Env> {
    private readonly clientPayloadCache = new Map<string, string>();

    /**
     * Cache the active shard alarm timestamp in memory so warm upgrades skip storage reads and redundant alarm writes.
     */
    private armedAlarmAt: number | null = null;

    constructor(ctx: DurableObjectState, env: Env) {
        super(ctx, env);
    }

    async fetch(request: Request): Promise<Response> {
        const url = new URL(request.url);
        const path = url.pathname;

        const isContact = path.startsWith("/cable/contact/");
        const isConnect = path.startsWith("/cable/connect/");
        const isNew = path.startsWith("/cable/new/");

        const parts = path.split("/");
        const identifier = isConnect ? parts[4] : parts[3];

        const clientPayload = request.headers.get("X-caBLE-Client-Payload");
        const hasClientPayload = clientPayload !== null;

        const role = inferRole(path, hasClientPayload);
        const peerRole: Role = role === "client" ? "authenticator" : "client";

        const now = Date.now();

        let activePeerSockets = this.ctx.getWebSockets(`${peerRole}:${identifier}`).filter(s => s.readyState === 1);
        let activeSameRoleSockets = this.ctx.getWebSockets(`${role}:${identifier}`).filter(s => s.readyState === 1);

        // Purge expired sockets on this tunnel before pairing checks in case shard alarm delivery lags behind wall-clock expiry.
        for (const sock of [...activePeerSockets, ...activeSameRoleSockets]) {
            const att = sock.deserializeAttachment() as SocketAttachment | null;
            if (att && !att.sealed && att.sessionDeadline <= now) {
                await this.sealTunnel(identifier, 1001, "FIDO Connection Lifetime Expired / Timeout");
                activePeerSockets = [];
                activeSameRoleSockets = [];
                break;
            }
        }

        // Reject orphaned "/cable/connect/" upgrades because the CMHD must allocate "/cable/new/" to obtain a routing ID before BLE advertising.
        if (isConnect && activePeerSockets.length === 0) {
            return createError("Not Found: Tunnel is not active", 404);
        }

        // Reject duplicate upgrades once Noise frames have been relayed, while allowing transient
        // cross-colo upgrade retries to replace an idle zero-frame socket of the same role.
        if (activePeerSockets.length > 0 && activeSameRoleSockets.length > 0) {
            const hasStartedSession = (s: WebSocket): boolean =>
                ((s.deserializeAttachment() as SocketAttachment | null)?.relayedFrames ?? 0) > 0;
            if (activePeerSockets.some(hasStartedSession) || activeSameRoleSockets.some(hasStartedSession)) {
                return createError("Forbidden: Room is full", 403);
            }
        }

        // Persist X-caBLE-Client-Payload per identifier on state-assisted initiation per CTAP 2.3 §11.5.2 / PXP v1.0 §5.3.2.
        if (isContact && hasClientPayload) {
            const normalizedPayload = clientPayload.toLowerCase();
            this.clientPayloadCache.set(identifier, normalizedPayload);
            await this.ctx.storage.put(`${DO_STATE_KEYS.CLIENT_PAYLOAD}:${identifier}`, normalizedPayload);
        }

        // Anchor an immutable session deadline across peer joins to prevent TTL extension without reading storage.
        const anchorSocket = activePeerSockets[0] ?? activeSameRoleSockets[0];
        const existingDeadline = (anchorSocket?.deserializeAttachment() as SocketAttachment | null)?.sessionDeadline;
        const hasValidTunnelAnchor = existingDeadline !== undefined && existingDeadline > now;
        const sessionDeadline = hasValidTunnelAnchor ? existingDeadline : now + DB_CONFIG.SESSION_TTL_MS;

        // Coalesce shared alarms into coarse buckets and verify storage once per wake to keep handshakes O(1) and self-heal unconfirmed writes.
        const alarmDeadline = alignAlarmBucket(sessionDeadline);
        if (this.armedAlarmAt === null) {
            this.armedAlarmAt = await this.ctx.storage.getAlarm();
        }
        if (this.armedAlarmAt === null || this.armedAlarmAt > alarmDeadline) {
            // Arm before accepting the socket so storage failures never leak open connections, bypassing output gating on 101 responses.
            await this.ctx.storage.setAlarm(alarmDeadline, { allowUnconfirmed: true });
            this.armedAlarmAt = alarmDeadline;
        }

        // Mark and evict stale pre-pairing socket of the same role so delayed close events cannot tear down QR re-scans.
        for (const sock of activeSameRoleSockets) {
            const prev = sock.deserializeAttachment() as SocketAttachment | null;
            if (prev && !prev.sealed) {
                try {
                    sock.serializeAttachment({ ...prev, sealed: true });
                } catch {}
            }
            try {
                sock.close(1000, "Replaced by new connection session");
            } catch {}
        }

        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);

        // Tag sockets by role+tunnel and tunnel ID to isolate concurrent Noise sessions inside the shared warm shard.
        this.ctx.acceptWebSocket(server, [`${role}:${identifier}`, `tunnel:${identifier}`]);
        server.serializeAttachment({
            tunnelId: identifier,
            role,
            isContact,
            relayedFrames: 0,
            relayedBytes: 0,
            sessionDeadline,
        } satisfies SocketAttachment);

        const headers = new Headers();
        headers.set("Sec-WebSocket-Protocol", "fido.cable");

        if (isNew) {
            // Derive the routing ID from ctx.id.name directly so the BLE payload matches the authoritative DO shard without cloning ingress requests.
            headers.set("X-Cable-Routing-Id", generateRoutingId(this.ctx.id.name));
        }

        // Forward cached client payload on state-assisted transactions so the authenticator can derive BLE proximity keys.
        if (isContact && role === "authenticator") {
            let cachedPayload = this.clientPayloadCache.get(identifier);
            if (cachedPayload === undefined) {
                cachedPayload = await this.ctx.storage.get<string>(`${DO_STATE_KEYS.CLIENT_PAYLOAD}:${identifier}`);
                if (cachedPayload !== undefined) {
                    this.clientPayloadCache.set(identifier, cachedPayload);
                }
            }
            if (cachedPayload) {
                headers.set("X-caBLE-Client-Payload", cachedPayload);
            }
        }

        return new Response(null, { status: 101, webSocket: client, headers });
    }

    async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string) {
        const attachment = ws.deserializeAttachment() as SocketAttachment | null;
        // Drop in-flight frames once this tunnel has been marked sealed without blocking unrelated tunnels in the shard.
        if (!attachment || attachment.sealed) {
            return;
        }

        const { tunnelId, role, sessionDeadline } = attachment;

        // Enforce hard session TTL on frame relay in case shared shard alarm delivery lags behind wall-clock expiry.
        if (Date.now() >= sessionDeadline) {
            if (ws.readyState === 1) {
                ws.close(1001, "FIDO Connection Lifetime Expired / Timeout");
            }
            await this.sealTunnel(tunnelId, 1001, "FIDO Connection Lifetime Expired / Timeout", ws);
            return;
        }

        const check = validateFrame(message);
        if (!check.valid) {
            if (ws.readyState === 1) {
                ws.close(check.code!, check.reason);
            }
            await this.sealTunnel(tunnelId, 1001, "Peer protocol violation", ws);
            return;
        }

        // Track frame and byte totals in socket attachment to cap relay abuse across hibernation without billed storage writes.
        const currentFrames = attachment.relayedFrames + 1;
        const currentBytes = attachment.relayedBytes + (message as ArrayBuffer).byteLength;
        if (currentFrames > DB_CONFIG.MAX_RELAYED_FRAMES || currentBytes > DB_CONFIG.MAX_RELAYED_BYTES) {
            if (ws.readyState === 1) {
                const reason = currentFrames > DB_CONFIG.MAX_RELAYED_FRAMES
                    ? "Policy Violation: Maximum session frame limit exceeded"
                    : "Policy Violation: Maximum session byte limit exceeded";
                ws.close(1008, reason);
            }
            await this.sealTunnel(tunnelId, 1001, "Peer policy violation", ws);
            return;
        }
        ws.serializeAttachment({
            ...attachment,
            relayedFrames: currentFrames,
            relayedBytes: currentBytes,
        } satisfies SocketAttachment);

        const targetRole: Role = role === "client" ? "authenticator" : "client";
        const peerSockets = this.ctx.getWebSockets(`${targetRole}:${tunnelId}`).filter(s => s.readyState === 1);

        // Tear down immediately when counterparty is absent because CTAP 2.3 Noise sessions cannot resume across disconnects.
        if (peerSockets.length === 0) {
            if (ws.readyState === 1) {
                ws.close(1001, "Peer disconnected");
            }
            await this.sealTunnel(tunnelId, 1001, "Peer disconnected", ws);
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
                await this.sealTunnel(tunnelId, 1001, "Peer disconnected", ws);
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
        const attachment = ws.deserializeAttachment() as SocketAttachment | null;
        // Skip reciprocal teardown across hibernation once sealTunnel() or pre-pairing replacement has marked the socket sealed.
        if (!attachment || attachment.sealed) {
            return;
        }

        const { tunnelId, role, sessionDeadline } = attachment;

        // Ignore delayed close events from pre-pairing sockets replaced by an active session on the same tunnel.
        const activeSameRoleSockets = this.ctx.getWebSockets(`${role}:${tunnelId}`).filter(s => s !== ws && s.readyState === 1);
        if (activeSameRoleSockets.length > 0) {
            return;
        }

        const peerRole: Role = role === "client" ? "authenticator" : "client";
        const activePeerSockets = this.ctx.getWebSockets(`${peerRole}:${tunnelId}`).filter(s => s.readyState === 1);
        // Skip teardown when a closing socket carries an older session deadline so stale disconnects cannot abort a newer session.
        if (activePeerSockets.some(s => (s.deserializeAttachment() as SocketAttachment | null)?.sessionDeadline !== sessionDeadline)) {
            return;
        }

        // Map clean empty close frames (1005) to 1000 to satisfy RFC 6455 close code constraints on outbound close.
        const closeCode = (code === 1000 || (code === 1005 && wasClean)) ? 1000 : 1001;
        const closeReason = closeCode === 1000 ? "Peer closed connection" : "Peer disconnected";
        await this.sealTunnel(tunnelId, closeCode, closeReason, ws);
    }

    async alarm() {
        // Clear the cached alarm timestamp immediately because the runtime has consumed the current alarm trigger.
        this.armedAlarmAt = null;

        const now = Date.now();
        const expiredTunnels = new Set<string>();
        let nextDeadline = Infinity;

        // Collect expired tunnels and the next unexpired deadline in a single pass to avoid duplicate attachment deserialization.
        for (const sock of this.ctx.getWebSockets()) {
            if (sock.readyState !== 1) continue;
            const att = sock.deserializeAttachment() as SocketAttachment | null;
            if (!att || att.sealed) continue;
            if (att.sessionDeadline <= now) {
                expiredTunnels.add(att.tunnelId);
            } else if (att.sessionDeadline < nextDeadline) {
                nextDeadline = att.sessionDeadline;
            }
        }

        for (const tunnelId of expiredTunnels) {
            await this.sealTunnel(tunnelId, 1001, "FIDO Connection Lifetime Expired / Timeout");
        }

        // Re-arm the shared shard alarm on coarse bucket boundaries so idle shards hibernate without fragmented recurring wakes.
        if (nextDeadline < Infinity) {
            const nextAlarm = alignAlarmBucket(nextDeadline);
            await this.ctx.storage.setAlarm(nextAlarm);
            this.armedAlarmAt = nextAlarm;
        }
    }

    private async sealTunnel(tunnelId: string, closeCode: number, closeReason: string, initiatorWs?: WebSocket) {
        let hasContactState = this.clientPayloadCache.delete(tunnelId);

        if (initiatorWs) {
            const initAtt = initiatorWs.deserializeAttachment() as SocketAttachment | null;
            if (initAtt) {
                hasContactState = hasContactState || initAtt.isContact;
                if (!initAtt.sealed) {
                    try {
                        initiatorWs.serializeAttachment({ ...initAtt, sealed: true });
                    } catch {}
                }
            }
        }

        for (const sock of this.ctx.getWebSockets(`tunnel:${tunnelId}`)) {
            if (sock === initiatorWs) continue;
            const att = sock.deserializeAttachment() as SocketAttachment | null;
            if (att) {
                hasContactState = hasContactState || att.isContact;
                if (!att.sealed) {
                    try {
                        sock.serializeAttachment({ ...att, sealed: true });
                    } catch {}
                }
            }
            if (sock.readyState === 1) {
                try {
                    sock.close(closeCode, closeReason);
                } catch {}
            }
        }

        // Avoid deleteAll() because a warm shard multiplexes concurrent tunnels and QR flows store zero durable rows.
        if (hasContactState) {
            await this.ctx.storage.delete(`${DO_STATE_KEYS.CLIENT_PAYLOAD}:${tunnelId}`);
        }
    }
}