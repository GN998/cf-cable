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
    MAX_RELAYED_FRAMES: 200,

    /**
     * Enforce a 5-minute absolute session lifetime to align with the W3C WebAuthn default ceremony timeout and CTAP 2.3 post-shutdown window.
     */
    SESSION_TTL_MS: 300000,
} as const;

export interface DOError extends Error {
    retryable?: boolean;
    overloaded?: boolean;
}