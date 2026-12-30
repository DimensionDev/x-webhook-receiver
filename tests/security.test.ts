import { afterAll, beforeAll, expect, test } from "bun:test";
import { createHmac } from "crypto";
import path from "node:path";
import {
    getClientAddress,
    getLoginRetryAfter,
    recordLoginFailure,
    resetLoginFailuresForTests,
} from "../src/auth/loginRateLimiter";
import { describeSignatureReject } from "../src/routes/xEventRoutes";

const SECRET = "test-consumer-secret";
const CLIENT_SECRET = "test-client-secret";
const PORT = "3987";
const BASE = `http://127.0.0.1:${PORT}`;
const ENTRY = path.resolve(import.meta.dir, "../index.ts");

function start(env: Record<string, string>) {
    return Bun.spawn([process.execPath, "--no-env-file", ENTRY], {
        env: { PATH: process.env.PATH ?? "", PORT, ...env },
        stdout: "ignore",
        stderr: "pipe",
    });
}

const sign = (body: string, secret = SECRET) =>
    "sha256=" + createHmac("sha256", secret).update(body).digest("base64");

const postEvent = (body: string, signature?: string) =>
    fetch(`${BASE}/webhooks/twitter`, {
        method: "POST",
        headers: signature ? { "x-twitter-webhooks-signature": signature } : {},
        body,
    });

const crc = (token: string) =>
    fetch(`${BASE}/webhooks/twitter?crc_token=${encodeURIComponent(token)}`);

const login = (password: string, cfConnectingIp: string) =>
    fetch(`${BASE}/api/auth/login`, {
        method: "POST",
        headers: { "cf-connecting-ip": cfConnectingIp },
        body: JSON.stringify({ username: "ray", password }),
    });

let server: ReturnType<typeof start>;

beforeAll(async () => {
    server = start({
        X_CONSUMER_SECRET: SECRET,
        DASHBOARD_USERNAME: "ray",
        DASHBOARD_PASSWORD: "correct-password",
        TRUST_PROXY: "true",
    });
    for (let i = 0; i < 50; i++) {
        if (await fetch(`${BASE}/login`).catch(() => null)) return;
        await Bun.sleep(100);
    }
    throw new Error("Server did not start");
});

afterAll(() => server?.kill());

// No for_user_id, so nothing is written to the database
const EVENT = '{"note":"héllo 你好"}';

test("events need a valid signature over the exact body", async () => {
    expect((await postEvent(EVENT)).status).toBe(403);
    expect((await postEvent(EVENT, "sha256=AAAA")).status).toBe(403);
    expect((await postEvent(EVENT + " ", sign(EVENT))).status).toBe(403);
    expect((await postEvent(EVENT, sign(EVENT))).status).toBe(200);
});

test("the OAuth 2.0 header and secret work when configured", async () => {
    const base = "http://127.0.0.1:3985";
    const child = start({
        PORT: "3985",
        X_CONSUMER_SECRET: SECRET,
        X_CLIENT_SECRET: CLIENT_SECRET,
        DASHBOARD_USERNAME: "ray",
        DASHBOARD_PASSWORD: "correct-password",
    });
    try {
        for (let i = 0; i < 50; i++) {
            if (await fetch(`${base}/login`).catch(() => null)) break;
            await Bun.sleep(100);
        }
        const post = (header: string, signature: string) =>
            fetch(`${base}/webhooks/twitter`, {
                method: "POST",
                headers: { [header]: signature },
                body: EVENT,
            }).then((r) => r.status);
        const oauth2 = "x-twitter-webhooks-signature-oauth2";
        const legacy = "x-twitter-webhooks-signature";

        expect(await post(oauth2, sign(EVENT, CLIENT_SECRET))).toBe(200);
        expect(await post(legacy, sign(EVENT))).toBe(200);
        expect(await post(oauth2, sign(EVENT))).toBe(403);
        expect(await post(legacy, sign(EVENT, CLIENT_SECRET))).toBe(403);

        const res = await fetch(`${base}/webhooks/twitter?crc_token=abc`);
        expect(await res.json()).toEqual({
            response_token: sign("abc", CLIENT_SECRET),
        });
    } finally {
        child.kill();
    }
});

test("CRC still works, but can't sign an event", async () => {
    const token = "MTk3ZjQ5-abc_123+/=";
    const res = await crc(token);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ response_token: sign(token) });

    expect((await crc(EVENT)).status).toBe(400);
    expect((await crc("{}")).status).toBe(400);
});

test("parallel login guesses are limited per client", async () => {
    const codes = await Promise.all(
        Array.from({ length: 50 }, (_, i) =>
            login(`guess-${i}`, "203.0.113.1").then((r) => r.status)
        )
    );
    expect(codes.filter((c) => c === 401)).toHaveLength(10);
    expect(codes.filter((c) => c === 429)).toHaveLength(40);

    const blocked = await login("correct-password", "203.0.113.1");
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);

    const other = await login("correct-password", "203.0.113.2");
    expect(other.status).toBe(200);
});

test("a mass failure storm does not lock out the admin on another IP", async () => {
    // Simulate ~200 failures across many clients (well above the old global cap of 100)
    const storm = await Promise.all(
        Array.from({ length: 200 }, (_, i) =>
            login("wrong", `198.51.100.${(i % 200) + 1}`).then((r) => r.status)
        )
    );
    expect(storm.every((c) => c === 401 || c === 429)).toBe(true);

    const admin = await login("correct-password", "203.0.113.50");
    expect(admin.status).toBe(200);
});

test("the server refuses to start with missing or default credentials", async () => {
    for (const env of [
        {},
        { DASHBOARD_USERNAME: "ray" },
        { DASHBOARD_USERNAME: "admin", DASHBOARD_PASSWORD: "admin" },
    ]) {
        const child = start({ ...env, PORT: "3986" } as Record<string, string>);
        const killer = setTimeout(() => child.kill(), 3000);
        expect(await child.exited).toBe(1);
        clearTimeout(killer);
    }
});

test("getClientAddress uses CF-Connecting-IP behind Cloudflare plus nginx", () => {
    const prev = process.env.TRUST_PROXY;
    process.env.TRUST_PROXY = "true";
    try {
        // Production header chain: visitor → Cloudflare → nginx (no real_ip).
        // nginx sets X-Real-IP=$remote_addr (CF edge) and appends that same
        // address as the last X-Forwarded-For hop.
        const cfEdge = "104.16.0.1";
        const visitor = "203.0.113.77";
        const req = new Request("http://localhost/api/auth/login", {
            headers: {
                "cf-connecting-ip": visitor,
                "x-real-ip": cfEdge,
                "x-forwarded-for": `${visitor}, ${cfEdge}`,
            },
        });
        expect(getClientAddress(req, "10.0.0.2")).toBe(visitor);

        // Forged leftmost XFF must not win over CF-Connecting-IP
        const forged = new Request("http://localhost/api/auth/login", {
            headers: {
                "cf-connecting-ip": visitor,
                "x-forwarded-for": `198.51.100.9, ${visitor}, ${cfEdge}`,
                "x-real-ip": cfEdge,
            },
        });
        expect(getClientAddress(forged, "10.0.0.2")).toBe(visitor);

        // Last XFF / X-Real-IP alone are Cloudflare edge — do not use them
        const noCfHeader = new Request("http://localhost/api/auth/login", {
            headers: {
                "x-real-ip": cfEdge,
                "x-forwarded-for": `${visitor}, ${cfEdge}`,
            },
        });
        expect(getClientAddress(noCfHeader, "10.0.0.2")).toBe("10.0.0.2");
    } finally {
        if (prev === undefined) delete process.env.TRUST_PROXY;
        else process.env.TRUST_PROXY = prev;
    }
});

test("getClientAddress ignores forwarded headers when TRUST_PROXY is off", () => {
    const prev = process.env.TRUST_PROXY;
    process.env.TRUST_PROXY = "false";
    try {
        const req = new Request("http://localhost/api/auth/login", {
            headers: {
                "cf-connecting-ip": "203.0.113.77",
                "x-forwarded-for": "203.0.113.77, 104.16.0.1",
            },
        });
        expect(getClientAddress(req, "10.0.0.2")).toBe("10.0.0.2");
    } finally {
        if (prev === undefined) delete process.env.TRUST_PROXY;
        else process.env.TRUST_PROXY = prev;
    }
});

test("per-client limit does not create a global lockout", () => {
    resetLoginFailuresForTests();
    const now = Date.now();
    for (let i = 0; i < 150; i++) {
        recordLoginFailure(`attacker-${i}`, now);
    }
    expect(getLoginRetryAfter("admin-ip", now)).toBe(0);
    for (let i = 0; i < 10; i++) {
        recordLoginFailure("admin-ip", now);
    }
    expect(getLoginRetryAfter("admin-ip", now)).toBeGreaterThan(0);
});

test("signature reject description names headers and secret presence only", () => {
    const prevClient = process.env.X_CLIENT_SECRET;
    const prevConsumer = process.env.X_CONSUMER_SECRET;
    process.env.X_CONSUMER_SECRET = SECRET;
    delete process.env.X_CLIENT_SECRET;
    try {
        const withLegacy = new Request("http://localhost/webhooks/twitter", {
            method: "POST",
            headers: {
                "x-twitter-webhooks-signature": "sha256=DOES_NOT_MATTER",
            },
            body: EVENT,
        });
        expect(describeSignatureReject(withLegacy)).toBe(
            "headers present: oauth2=false, legacy=true; secrets configured: client=false, consumer=true"
        );

        const withBoth = new Request("http://localhost/webhooks/twitter", {
            method: "POST",
            headers: {
                "x-twitter-webhooks-signature": "sha256=A",
                "x-twitter-webhooks-signature-oauth2": "sha256=B",
            },
            body: EVENT,
        });
        process.env.X_CLIENT_SECRET = CLIENT_SECRET;
        expect(describeSignatureReject(withBoth)).toBe(
            "headers present: oauth2=true, legacy=true; secrets configured: client=true, consumer=true"
        );

        // Must not echo header values
        const text = describeSignatureReject(withLegacy);
        expect(text.includes("DOES_NOT_MATTER")).toBe(false);
        expect(text.includes(SECRET)).toBe(false);
    } finally {
        if (prevClient === undefined) delete process.env.X_CLIENT_SECRET;
        else process.env.X_CLIENT_SECRET = prevClient;
        if (prevConsumer === undefined) delete process.env.X_CONSUMER_SECRET;
        else process.env.X_CONSUMER_SECRET = prevConsumer;
    }
});

test("API key auth for messages stays independent of dashboard login limits", async () => {
    const base = "http://127.0.0.1:3984";
    const apiKey = "test-api-key-not-a-secret-for-prod";
    const child = start({
        PORT: "3984",
        X_CONSUMER_SECRET: SECRET,
        DASHBOARD_USERNAME: "ray",
        DASHBOARD_PASSWORD: "correct-password",
        X_API_KEY: apiKey,
        TRUST_PROXY: "true",
    });
    try {
        for (let i = 0; i < 50; i++) {
            if (await fetch(`${base}/login`).catch(() => null)) break;
            await Bun.sleep(100);
        }
        // Exhaust login limit for one IP — must not affect API key access
        await Promise.all(
            Array.from({ length: 15 }, (_, i) =>
                fetch(`${base}/api/auth/login`, {
                    method: "POST",
                    headers: { "cf-connecting-ip": "203.0.113.9" },
                    body: JSON.stringify({
                        username: "ray",
                        password: `bad-${i}`,
                    }),
                })
            )
        );
        const res = await fetch(`${base}/api/messages?user_id=1&size=1`, {
            headers: { "X-API-KEY": apiKey },
        });
        expect(res.status).toBe(200);
    } finally {
        child.kill();
    }
});
