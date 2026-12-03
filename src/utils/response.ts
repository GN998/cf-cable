// src/utils/response.ts

/**
 * Omit CORS headers because RFC 6455 and CTAP 2.3 WebSocket tunnel handshakes never use browser CORS preflights.
 */
export function createResponse(body: BodyInit | null, status: number, extraHeaders?: HeadersInit): Response {
    return new Response(body, { status, headers: extraHeaders });
}

/**
 * Format plain-text HTTP rejection responses consistently across gateway and room guards.
 */
export function createError(message: string, status: number): Response {
    return createResponse(message, status);
}