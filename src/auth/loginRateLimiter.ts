// Limits failed logins per client and across all clients (in memory).
const WINDOW_MS = 15 * 60 * 1000;
const MAX_FAILURES_PER_CLIENT = 10;
const MAX_FAILURES_GLOBAL = 100;

// Timestamps of recent failures. The global cap also bounds the memory used.
let failures: { client: string; at: number }[] = [];

/**
 * Returns the seconds to wait before another attempt, or 0 if one is allowed
 */
export function getLoginRetryAfter(client: string, now = Date.now()): number {
    failures = failures.filter((f) => now - f.at < WINDOW_MS);
    const own = failures.filter((f) => f.client === client);

    let blockedBy: { at: number } | undefined;
    if (own.length >= MAX_FAILURES_PER_CLIENT) {
        blockedBy = own[own.length - MAX_FAILURES_PER_CLIENT];
    } else if (failures.length >= MAX_FAILURES_GLOBAL) {
        blockedBy = failures[failures.length - MAX_FAILURES_GLOBAL];
    }
    return blockedBy ? Math.ceil((blockedBy.at + WINDOW_MS - now) / 1000) : 0;
}

export function recordLoginFailure(client: string, now = Date.now()): void {
    failures.push({ client, at: now });
}

export function clearLoginFailures(client: string): void {
    failures = failures.filter((f) => f.client !== client);
}

/**
 * Identify the client for rate limiting. X-Forwarded-For can be forged, so it
 * is only used when TRUST_PROXY=true, and only its last entry, which is the
 * one added by the nearest proxy.
 */
export function getClientAddress(
    req: Request,
    socketAddress: string | undefined
): string {
    if (process.env.TRUST_PROXY === "true") {
        const forwarded = req.headers.get("x-forwarded-for");
        const last = forwarded?.split(",").pop()?.trim();
        if (last) return last;
    }
    return socketAddress ?? "unknown";
}
