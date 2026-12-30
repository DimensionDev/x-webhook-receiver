import { afterAll, beforeAll, expect, test } from "bun:test";
import { createHmac } from "crypto";
import path from "node:path";

const SECRET = "test-consumer-secret";
const CLIENT_SECRET = "test-client-secret";
const PORT = "3987";
const BASE = `http://127.0.0.1:${PORT}`;
const ENTRY = path.resolve(import.meta.dir, "../index.ts");

function start(env: Record<string, string>) {
    return Bun.spawn([process.execPath, "--no-env-file", ENTRY], {
        env: { PATH: process.env.PATH ?? "", PORT, ...env },
        stdout: "ignore",
        stderr: "ignore",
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

const login = (password: string, forwardedFor: string) =>
    fetch(`${BASE}/api/auth/login`, {
        method: "POST",
        headers: { "x-forwarded-for": forwardedFor },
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

    // A forged entry in front of the proxy's own does not help
    const forged = await login("x", "198.51.100.9, 203.0.113.1");
    expect(forged.status).toBe(429);

    const other = await login("correct-password", "203.0.113.2");
    expect(other.status).toBe(200);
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
