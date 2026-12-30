// Limits failed logins per client (in memory).
const WINDOW_MS = 15 * 60 * 1000;
const MAX_FAILURES_PER_CLIENT = 10;
// Caps stored failure rows only. A global *block* would let a distributed
// guess storm lock out the real admin (this service has seen ~10k failures/hour).
const MAX_FAILURES_TRACKED = 10_000;

// Timestamps of recent failures.
let failures: { client: string; at: number }[] = [];

/**
 * Returns the seconds to wait before another attempt, or 0 if one is allowed
 */
export function getLoginRetryAfter(client: string, now = Date.now()): number {
    failures = failures.filter((f) => now - f.at < WINDOW_MS);
    const own = failures.filter((f) => f.client === client);

    if (own.length >= MAX_FAILURES_PER_CLIENT) {
        const blockedBy = own[own.length - MAX_FAILURES_PER_CLIENT]!;
        return Math.ceil((blockedBy.at + WINDOW_MS - now) / 1000);
    }
    return 0;
}

export function recordLoginFailure(client: string, now = Date.now()): void {
    failures.push({ client, at: now });
    if (failures.length > MAX_FAILURES_TRACKED) {
        failures = failures.slice(-MAX_FAILURES_TRACKED);
    }
}

export function clearLoginFailures(client: string): void {
    failures = failures.filter((f) => f.client !== client);
}

/** Test helper: wipe in-memory state between cases */
export function resetLoginFailuresForTests(): void {
    failures = [];
}

/**
 * Identify the client for rate limiting.
 *
 * Production (Cloudflare → nginx → this app, nginx without real_ip):
 * - nginx sets X-Real-IP to $remote_addr (Cloudflare edge)
 * - nginx sets X-Forwarded-For via $proxy_add_x_forwarded_for, so the LAST
 *   entry is also the Cloudflare edge address
 * Taking that last XFF hop (or X-Real-IP) would put every visitor in one
 * bucket and let an attacker lock out the admin.
 *
 * When TRUST_PROXY=true we therefore use CF-Connecting-IP, which Cloudflare
 * sets to the visitor address. Trust assumption: this is only safe if clients
 * cannot reach the origin except through Cloudflare; otherwise the header can
 * be forged. If the header is missing, we fall back to the socket address
 * (shared behind nginx) rather than a Cloudflare edge IP from XFF/X-Real-IP.
 */
export function getClientAddress(
    req: Request,
    socketAddress: string | undefined
): string {
    if (process.env.TRUST_PROXY === "true") {
        const cfConnecting = req.headers.get("cf-connecting-ip")?.trim();
        if (cfConnecting) return cfConnecting;
    }
    return socketAddress ?? "unknown";
}
