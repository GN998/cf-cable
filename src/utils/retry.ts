// src/utils/retry.ts
import { DOError } from "../types";

const MAX_RETRIES = 2;
const INITIAL_BACKOFF_MS = 20;

/**
 * Retry transient Durable Object stub failures with jittered exponential backoff while
 * respecting platform overload signals.
 */
export async function withExponentialBackoff<T>(
    operation: () => Promise<T>
): Promise<T> {
    let retries = 0;
    
    while (true) {
        try {
            return await operation();
        } catch (error) {
            const doError = error as DOError;
            
            // Never retry overloaded Durable Objects per Cloudflare error-handling guidelines to prevent cascading failures.
            if (doError.overloaded) {
                console.error("Durable Object overloaded. Circuit broken.");
                throw doError;
            }
            
            // Abort immediately on non-retryable application errors or once retry attempts are exhausted.
            if (!doError.retryable || retries >= MAX_RETRIES) {
                throw doError;
            }

            retries++;
            
            // Scale delay exponentially (20ms -> 40ms) and add 0-50ms jitter to prevent thundering-herd retries.
            const backoff = INITIAL_BACKOFF_MS * Math.pow(2, retries - 1);
            const jitter = Math.random() * 50;
            
            await new Promise(resolve => setTimeout(resolve, backoff + jitter));
        }
    }
}