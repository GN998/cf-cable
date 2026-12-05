// src/utils/fido.ts
import { Role } from "../types";

const MAX_ENCODED_COLO = 17576;

/**
 * Assign participant role deterministically from the tunnel endpoint path rather than
 * fragile `Origin` headers that native OS WebAuthn clients omit.
 *
 * Map `/cable/new/` (Chromium caBLEv2 CMHD allocation convention) to `authenticator` and
 * `/cable/connect/` (CTAP 2.3 §11.5.1.1.1 / PXP v1.0 §6.1.1) to `client`.
 */
export function inferRole(
    path: string,
    hasClientPayload: boolean
): Role {
    const isContact = path.startsWith("/cable/contact/");
    const isConnect = path.startsWith("/cable/connect/");
    const isNew = path.startsWith("/cable/new/");

    // Map "/cable/new/" to "authenticator" because the CMHD allocates the tunnel before advertising its routing ID over BLE.
    if (isNew) {
        return "authenticator";
    }

    if (isContact) {
        // Assign "client" when X-caBLE-Client-Payload is present per CTAP 2.3 §11.5.2 / PXP v1.0 §5.3.2, mapping payload-free joins to the CMHD.
        return hasClientPayload ? "client" : "authenticator";
    }

    // Map "/cable/connect/" to "client" because the client platform joins with the decrypted BLE routing ID per CTAP 2.3 §11.5.1.1.1 / PXP v1.0 §6.1.1.
    if (isConnect) {
        return "client";
    }

    // Fall back to header presence for unrecognized future routing prefixes.
    return hasClientPayload ? "client" : "authenticator";
}

/**
 * Normalize edge IATA airport codes so missing or local-dev metadata still maps to a
 * deterministic 15-bit base-26 shard coordinate.
 */
function normalizeColo(colo: unknown): string {
    return typeof colo === "string" && /^[A-Z]{3}$/.test(colo) ? colo : "UNK";
}

/**
 * Map "/cable/new/" upgrades to a single warm Durable Object shard per edge colo to
 * eliminate cold global idFromName coordination without diluting warm hit rates.
 */
export function resolveNewShardKey(colo: unknown): string {
    return `shard:${normalizeColo(colo)}`;
}

/**
 * Decode the 24-bit routing ID on "/cable/connect/" to converge the client onto the
 * authenticator's warm colo shard without external KV lookups, returning null on invalid coordinates.
 */
export function resolveConnectShardKey(routingId: string): string | null {
    const packed = parseInt(routingId, 16);
    const encodedColo = (packed >>> 9) & 0x7fff;
    if (encodedColo < 1 || encodedColo > MAX_ENCODED_COLO) {
        return null;
    }

    const coloIndex = encodedColo - 1;
    const c0 = Math.floor(coloIndex / 676) + 65;
    const rem = coloIndex % 676;
    const c1 = Math.floor(rem / 26) + 65;
    const c2 = (rem % 26) + 65;

    return `shard:${String.fromCharCode(c0, c1, c2)}`;
}

/**
 * Pack the 15-bit edge colo index and 9-bit random salt into the 24-bit BLE routing ID
 * per CTAP 2.3 §11.5.1 / PXP v1.0 §5.4.1 so peers converge on the authoritative warm shard.
 */
export function generateRoutingId(shardKey: string | undefined): string {
    const shardColo = shardKey?.startsWith("shard:") ? shardKey.slice(6) : undefined;
    const normColo = normalizeColo(shardColo);

    // Offset base-26 index by +1 so valid routing IDs never collide with all-zero 000000 sentinels.
    const encodedColo =
        (normColo.charCodeAt(0) - 65) * 676 +
        (normColo.charCodeAt(1) - 65) * 26 +
        (normColo.charCodeAt(2) - 65) +
        1;

    const rand = new Uint8Array(2);
    crypto.getRandomValues(rand);
    const salt = ((rand[0] << 8) | rand[1]) & 0x1ff;
    const packed = (encodedColo << 9) | salt;

    const bytes = new Uint8Array([
        (packed >>> 16) & 0xff,
        (packed >>> 8) & 0xff,
        packed & 0xff,
    ]);
    // Use native V8 lowercase hex encoding to avoid intermediate array and string allocations.
    return bytes.toHex();
}

/**
 * Enforce strict URL identifier character sets at the edge to prevent path traversal and
 * Durable Object namespace pollution.
 */
export function validateIdentifier(identifier: string, isContact: boolean): boolean {
    if (isContact) {
        // Accept base64url-encoded contact IDs per CTAP 2.3 §11.5.2 / PXP v1.0 §5.3.2 while tolerating optional padding.
        return /^[A-Za-z0-9_-]{1,512}=*$/.test(identifier);
    }
    // Require a 16-byte (32-char lowercase hex) QR-derived tunnel ID per CTAP 2.3 §11.5.1.1.1 / PXP v1.0 §6.1.1.
    return /^[a-f0-9]{32}$/.test(identifier);
}

/**
 * Enforce outer WebSocket frame invariants without inspecting end-to-end encrypted
 * Noise `KNpsk0` / `NKpsk0` AEAD payloads.
 */
export function validateFrame(message: ArrayBuffer | string): { valid: boolean; code?: number; reason?: string } {
    // Reject text frames because CTAP 2.3 §11.5.1.1.1 / PXP v1.0 §6.1.1 permit binary WebSocket frames exclusively.
    if (typeof message === "string") {
        return { valid: false, code: 1003, reason: "Unsupported Data: FIDO caBLE requires binary frames" };
    }

    // Reject zero-byte payloads because both Noise handshake frames and post-handshake typed AEAD messages are always non-empty per CTAP 2.3 §11.5.1.2 / PXP v1.0 §6.2.
    if (message.byteLength === 0) {
        return { valid: false, code: 1002, reason: "Protocol Error: Empty message is not allowed in caBLE" };
    }

    // Cap ciphertext at 1 MiB plus max 256-byte padding and 16-byte GCM tag headroom (1,048,848-byte protocol max) per CTAP 2.3 §11.5.1.2 / PXP v1.0 §6.2.
    if (message.byteLength > 1049600) {
        return { valid: false, code: 1009, reason: "Message Too Big: Exceeds 1,049,600 byte ciphertext limit" };
    }

    return { valid: true };
}