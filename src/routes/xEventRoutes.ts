import crypto from "crypto";

// Helper to create a JSON response (can be shared or redefined)
function jsonResponse(
    status: number,
    body: any,
    method: string,
    pathname: string
): Response {
    const bodyStr = JSON.stringify(body);
    console.log(
        `[X_EVENT_RESPONSE] ${method} ${pathname} - Status: ${status}, Body: ${bodyStr}`
    );
    return new Response(bodyStr, {
        status,
        headers: { "Content-Type": "application/json" },
    });
}

// Helper for plain text or empty response
function textResponse(
    status: number,
    text: string,
    method: string,
    pathname: string
): Response {
    console.log(
        `[X_EVENT_RESPONSE] ${method} ${pathname} - Status: ${status}, Body: ${text || "(empty)"}`
    );
    return new Response(text, { status });
}

// The CRC response and the event signature are the same HMAC with the same key,
// so a CRC request could be used to sign a forged event. Events are JSON
// objects, so accepting only these characters (no braces or quotes) prevents it.
const CRC_TOKEN_PATTERN = /^[A-Za-z0-9+/=._~-]{1,512}$/;

/**
 * Verify a signature header against the raw request body
 */
function isValidSignature(
    body: Buffer,
    signature: string | null,
    secret: string | undefined
): boolean {
    if (!signature || !secret) return false;
    const expected = Buffer.from(
        "sha256=" +
            crypto.createHmac("sha256", secret).update(body).digest("base64")
    );
    const received = Buffer.from(signature);
    return (
        received.length === expected.length &&
        crypto.timingSafeEqual(received, expected)
    );
}

/** Safe reject reason for logs/tests: header *names* and whether secrets exist — never values or body */
export function describeSignatureReject(req: Request): string {
    const oauth2 = req.headers.has("x-twitter-webhooks-signature-oauth2");
    const legacy = req.headers.has("x-twitter-webhooks-signature");
    const hasClientSecret = Boolean(process.env.X_CLIENT_SECRET);
    const hasConsumerSecret = Boolean(process.env.X_CONSUMER_SECRET);
    return (
        `headers present: oauth2=${oauth2}, legacy=${legacy}; ` +
        `secrets configured: client=${hasClientSecret}, consumer=${hasConsumerSecret}`
    );
}

// At most one reject detail line per minute, plus a count of suppressed repeats
let lastSignatureRejectLogAt = 0;
let suppressedSignatureRejects = 0;

function logSignatureReject(req: Request): void {
    const now = Date.now();
    if (now - lastSignatureRejectLogAt < 60_000) {
        suppressedSignatureRejects++;
        return;
    }
    const suppressed = suppressedSignatureRejects;
    suppressedSignatureRejects = 0;
    lastSignatureRejectLogAt = now;
    const suffix =
        suppressed > 0
            ? `; suppressed ${suppressed} similar log(s) in the last minute`
            : "";
    console.warn(
        `[X_EVENT_POST] Rejected: missing or invalid signature (${describeSignatureReject(req)})${suffix}`
    );
}

async function handleCrcCheck(req: Request, url: URL): Promise<Response> {
    const crcToken = url.searchParams.get("crc_token");
    console.log(
        `[X_EVENT_CRC] Received GET request for CRC check. CRC Token: ${crcToken}`
    );

    if (!crcToken) {
        console.error(
            "[X_EVENT_CRC] Error: crc_token missing from query parameters."
        );
        return jsonResponse(
            400,
            { error: "crc_token query parameter missing" },
            req.method,
            url.pathname
        );
    }

    if (!CRC_TOKEN_PATTERN.test(crcToken)) {
        console.error("[X_EVENT_CRC] Error: crc_token has an invalid format.");
        return jsonResponse(
            400,
            { error: "crc_token has an invalid format" },
            req.method,
            url.pathname
        );
    }

    const secret = process.env.X_CLIENT_SECRET || process.env.X_CONSUMER_SECRET;
    if (!secret) {
        console.error(
            "[X_EVENT_CRC] Error: Neither X_CLIENT_SECRET nor X_CONSUMER_SECRET is set in environment variables."
        );
        return jsonResponse(
            500,
            { error: "Server configuration error: Missing consumer secret." },
            req.method,
            url.pathname
        );
    }

    try {
        const hmac = crypto.createHmac("sha256", secret);
        hmac.update(crcToken);
        const responseToken = "sha256=" + hmac.digest("base64");

        console.log(`[X_EVENT_CRC] Generated response_token: ${responseToken}`);
        return jsonResponse(
            200,
            { response_token: responseToken },
            req.method,
            url.pathname
        );
    } catch (error) {
        console.error(
            "[X_EVENT_CRC] Error during HMAC SHA256 generation:",
            error
        );
        return jsonResponse(
            500,
            { error: "Internal server error during CRC processing." },
            req.method,
            url.pathname
        );
    }
}

// Update handleEventPost to accept and use the broadcast function
async function handleEventPost(
    req: Request,
    url: URL,
    callback: (message: any) => void | Promise<void>
): Promise<Response> {
    console.log(`[X_EVENT_POST] Received POST request for event data.`);

    const clientSecret = process.env.X_CLIENT_SECRET;
    const consumerSecret = process.env.X_CONSUMER_SECRET;
    if (!clientSecret && !consumerSecret) {
        console.error(
            "[X_EVENT_POST] Error: Neither X_CLIENT_SECRET nor X_CONSUMER_SECRET is set in environment variables."
        );
        return textResponse(500, "", req.method, url.pathname);
    }

    const rawBody = Buffer.from(await req.arrayBuffer());
    // X signs with the OAuth 2.0 client secret, the OAuth 1.0 consumer secret,
    // or both, each in its own header
    const isSigned =
        isValidSignature(
            rawBody,
            req.headers.get("x-twitter-webhooks-signature-oauth2"),
            clientSecret
        ) ||
        isValidSignature(
            rawBody,
            req.headers.get("x-twitter-webhooks-signature"),
            consumerSecret
        );
    if (!isSigned) {
        logSignatureReject(req);
        return textResponse(403, "Forbidden", req.method, url.pathname);
    }

    try {
        const eventData = JSON.parse(rawBody.toString("utf8"));
        // Required for CRC_TOKEN_PATTERN to be a sufficient safeguard
        if (
            typeof eventData !== "object" ||
            eventData === null ||
            Array.isArray(eventData)
        ) {
            throw new Error("Event payload is not a JSON object");
        }
        console.log("[X_EVENT_POST] --- Received Webhook Event ---");
        console.log(JSON.stringify(eventData, null, 2));
        console.log("[X_EVENT_POST] -----------------------------");

        // Call the callback (which may be async for persistence)
        await callback(eventData);

        return textResponse(200, "", req.method, url.pathname); // X expects 200 OK
    } catch (error) {
        console.error(
            "[X_EVENT_POST] Error processing POST request or non-JSON body:",
            error
        );
        // Even if there's an error processing, X might expect a 200 OK
        // to prevent retries, or a specific error code if it's a malformed request.
        // For now, returning 200 as per the example's successful POST handling.
        // If X sends something unparseable, it's their issue, not ours to block with a non-200.
        return textResponse(200, "", req.method, url.pathname);
    }
}

export async function handleXEventRoutes(
    req: Request,
    url: URL,
    callback: (message: any) => void | Promise<void>
): Promise<Response | null> {
    // Assuming the path is /webhooks/twitter as per the X example
    if (url.pathname === "/webhooks/twitter") {
        if (req.method === "GET") {
            return handleCrcCheck(req, url);
        }
        if (req.method === "POST") {
            // Pass the broadcast function to handleEventPost
            return handleEventPost(req, url, callback);
        }
        // Method Not Allowed for other HTTP methods on this path
        console.log(
            `[X_EVENT_HANDLER] Method ${req.method} not allowed for ${url.pathname}`
        );
        return textResponse(
            405,
            "Method Not Allowed",
            req.method,
            url.pathname
        );
    }
    return null; // Not a route handled by this module
}
