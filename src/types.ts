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
     * Persist hex-encoded X-caBLE-Client-Payload across hibernation per CTAP 2.3 §11.5.2 /
     * PXP v1.0 §5.3.2 so the joining CMHD can derive BLE EID and Noise PSK keys.
     */
    CLIENT_PAYLOAD: "state:client_payload",
} as const;

export const DB_CONFIG = {
    /**
     * Cap total relayed frames per connection to prevent unauthorized data tunneling abuse.
     */
    MAX_RELAYED_FRAMES: 100,

    /**
     * Cap cumulative relayed ciphertext bytes per connection to curb proxy abuse while
     * accommodating a max-size CTAP 2.3 / PXP v1.0 payload plus Noise handshake overhead.
     */
    MAX_RELAYED_BYTES: 4194304,

    /**
     * Enforce a 5-minute absolute session lifetime to align with the W3C WebAuthn Level 3 §15.1
     * default ceremony timeout and the CTAP 2.3 §11.5.1.2 / PXP v1.0 §6.2 post-shutdown window.
     */
    SESSION_TTL_MS: 300000,

    /**
     * Coalesce shared shard alarms into 30-second buckets to batch residual sweeps and avoid
     * per-tunnel billed alarm write amplification.
     */
    ALARM_COALESCE_MS: 30000,
} as const;

export interface DOError extends Error {
    retryable?: boolean;
    overloaded?: boolean;
}