// src/types.ts
export type Role = "client" | "authenticator";

export interface Env {
    /**
     * Provide namespace access for routing requests to Durable Object instances.
     */
    TUNNEL_ROOM: DurableObjectNamespace;
}

export const DO_STATE_KEYS = {
    /**
     * Persist hex-encoded X-caBLE-Client-Payload across hibernation so the mobile authenticator can derive EID and PSK keys upon joining.
     */
    CLIENT_PAYLOAD: "state:client_payload",
} as const;

export const DB_CONFIG = {
    /**
     * Cap total relayed frames per connection to prevent unauthorized data tunneling abuse.
     */
    MAX_RELAYED_FRAMES: 100,

    /**
     * Cap cumulative relayed ciphertext bytes per connection to curb proxy abuse while accommodating a max-size CTAP 2.3 frame plus handshake overhead.
     */
    MAX_RELAYED_BYTES: 2097152,

    /**
     * Enforce a 5-minute absolute session lifetime to align with the W3C WebAuthn default ceremony timeout and CTAP 2.3 post-shutdown window.
     */
    SESSION_TTL_MS: 300000,
} as const;

export interface DOError extends Error {
    retryable?: boolean;
    overloaded?: boolean;
}