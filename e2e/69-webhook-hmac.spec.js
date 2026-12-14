import { test, expect } from "@playwright/test";
import http from "node:http";
import crypto from "node:crypto";
import { resetDb, setUserRole, BACKEND, startCaptureServer } from "./helpers.js";

async function ensureUser(request, name) {
  const res = await request.get(`${BACKEND}/api/users/me`, {
    headers: { "X-User-Id": name },
  });
  expect(res.ok()).toBe(true);
  return (await res.json()).id;
}

/** Wait until the capture array has at least `min` entries. */
async function waitForCaptures(captures, min = 1, timeoutMs = 5000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (captures.length >= min) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(
    `waitForCaptures: only saw ${captures.length} of ${min} requests`,
  );
}

/** Poll the deliveries endpoint until at least `min` rows are present. */
async function waitForDeliveries(
  request,
  adminName,
  webhookId,
  min = 1,
  timeoutMs = 5000,
) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await request.get(
      `${BACKEND}/api/webhooks/${webhookId}/deliveries`,
      { headers: { "X-User-Id": adminName } },
    );
    if (res.ok()) {
      const rows = await res.json();
      if (rows.length >= min) return rows;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`waitForDeliveries: never reached ${min} rows`);
}

test.describe("Webhook HMAC payload signing", () => {
  test.beforeEach(async () => {
    await resetDb();
  });

  test("signed webhook delivers X-Webhook-Signature matching HMAC-SHA256(body, secret)", async ({
    request,
  }) => {
    const capture = await startCaptureServer();
    try {
      await ensureUser(request, "alice");
      await setUserRole("alice", "admin");

      const secret = "s3cr3t-key-with-mixed-Chars-!@#";
      const hook = await request
        .post(`${BACKEND}/api/webhooks`, {
          headers: {
            "X-User-Id": "alice",
            "Content-Type": "application/json",
          },
          data: {
            name: "hmac-hook",
            url: capture.url,
            secret,
            kinds: ["assigned"],
          },
        })
        .then((r) => {
          expect(r.status()).toBe(201);
          return r.json();
        });

      // Trigger the synthetic 'assigned' event — same path the Admin UI
      // exercises when an operator clicks the "Test" button.
      const testRes = await request.post(
        `${BACKEND}/api/webhooks/${hook.id}/test`,
        { headers: { "X-User-Id": "alice" } },
      );
      expect([200, 202, 204]).toContain(testRes.status());

      await waitForCaptures(capture.captures, 1);
      expect(capture.captures.length).toBe(1);

      const [received] = capture.captures;
      const sigHeader = received.headers["x-webhook-signature"];
      expect(sigHeader).toBeTruthy();
      expect(sigHeader).toMatch(/^sha256=[0-9a-f]{64}$/);

      // Recompute the HMAC client-side and demand byte equality.
      const expected =
        "sha256=" +
        crypto.createHmac("sha256", secret).update(received.body).digest("hex");
      expect(sigHeader).toBe(expected);

      // The HMAC-SHA384 V2 header is sent alongside, over the same body.
      const sigV2 = received.headers["x-webhook-signature-v2"];
      expect(sigV2).toMatch(/^sha384=[0-9a-f]{96}$/);
      expect(sigV2).toBe(
        "sha384=" +
          crypto.createHmac("sha384", secret).update(received.body).digest("hex"),
      );

      // V3 binds a send timestamp: HMAC-SHA384 over "<ts>.<body>".
      const ts = received.headers["x-webhook-timestamp"];
      expect(ts).toMatch(/^[1-9][0-9]*$/);
      expect(Math.abs(Date.now() / 1000 - Number(ts))).toBeLessThanOrEqual(300);
      expect(received.headers["x-webhook-signature-v3"]).toBe(
        "sha384=" +
          crypto
            .createHmac("sha384", secret)
            .update(ts + "." + received.body)
            .digest("hex"),
      );

      // The pre-HMAC literal-secret header must be gone — this is the
      // wire-level guarantee operators rely on to know the secret is
      // never exposed in transit.
      expect(received.headers["x-webhook-secret"]).toBeUndefined();

      // Sanity: server logged the delivery as a 200 success.
      const rows = await waitForDeliveries(request, "alice", hook.id, 1);
      expect(rows[0].httpStatus).toBe(200);
      expect(rows[0].error).toBeNull();
    } finally {
      await capture.close();
    }
  });

  test("webhook with empty secret is delivered unsigned (no X-Webhook-Signature)", async ({
    request,
  }) => {
    const capture = await startCaptureServer();
    try {
      await ensureUser(request, "alice");
      await setUserRole("alice", "admin");

      const hook = await request
        .post(`${BACKEND}/api/webhooks`, {
          headers: {
            "X-User-Id": "alice",
            "Content-Type": "application/json",
          },
          data: {
            name: "unsigned-hook",
            url: capture.url,
            // Explicit empty secret — the "opt-in to signing" path.
            secret: "",
            kinds: ["assigned"],
          },
        })
        .then((r) => r.json());

      const testRes = await request.post(
        `${BACKEND}/api/webhooks/${hook.id}/test`,
        { headers: { "X-User-Id": "alice" } },
      );
      expect([200, 202, 204]).toContain(testRes.status());

      await waitForCaptures(capture.captures, 1);
      const [received] = capture.captures;
      expect(received.headers["x-webhook-signature"]).toBeUndefined();
      expect(received.headers["x-webhook-signature-v2"]).toBeUndefined();
      expect(received.headers["x-webhook-signature-v3"]).toBeUndefined();
      expect(received.headers["x-webhook-timestamp"]).toBeUndefined();
      expect(received.headers["x-webhook-secret"]).toBeUndefined();

      // Delivery row is still recorded, even though no header was sent.
      const rows = await waitForDeliveries(request, "alice", hook.id, 1);
      expect(rows.length).toBe(1);
      expect(rows[0].httpStatus).toBe(200);
    } finally {
      await capture.close();
    }
  });
  test("V3-only webhook sends only the timestamp and V3 headers and enforces a 48-byte secret", async ({
    request,
  }) => {
    const capture = await startCaptureServer();
    try {
      await ensureUser(request, "alice");
      await setUserRole("alice", "admin");
      const headers = { "X-User-Id": "alice", "Content-Type": "application/json" };
      const longSecret = crypto.randomBytes(48).toString("base64"); // 64 bytes
      const shortSecret = crypto.randomBytes(8).toString("hex"); // 16 bytes

      const create = (data) =>
        request.post(`${BACKEND}/api/webhooks`, {
          headers,
          data: { name: "v3-only", url: capture.url, kinds: ["assigned"], ...data },
        });

      // 400s: short secret, no secret.
      for (const secret of [shortSecret, undefined]) {
        const res = await create({ secret, signatureVersions: "v3" });
        expect(res.status()).toBe(400);
        const text = await res.text();
        expect(text).toContain("48 bytes");
        if (secret) expect(text).not.toContain(secret);
      }
      const bogus = await create({ secret: longSecret, signatureVersions: "v2" });
      expect(bogus.status()).toBe(400);
      expect(await bogus.text()).not.toContain(longSecret);

      const hook = await create({ secret: longSecret, signatureVersions: "v3" }).then(
        (r) => {
          expect(r.status()).toBe(201);
          return r.json();
        },
      );
      expect(hook.signatureVersions).toBe("v3");

      const fire = async (n) => {
        const res = await request.post(`${BACKEND}/api/webhooks/${hook.id}/test`, {
          headers: { "X-User-Id": "alice" },
        });
        expect([200, 202, 204]).toContain(res.status());
        await waitForCaptures(capture.captures, n);
        return capture.captures[n - 1];
      };

      const first = await fire(1);
      expect(first.headers["x-webhook-signature"]).toBeUndefined();
      expect(first.headers["x-webhook-signature-v2"]).toBeUndefined();
      const ts = first.headers["x-webhook-timestamp"];
      expect(ts).toMatch(/^[1-9][0-9]*$/);
      expect(first.headers["x-webhook-signature-v3"]).toBe(
        "sha384=" +
          crypto
            .createHmac("sha384", longSecret)
            .update(ts + "." + first.body)
            .digest("hex"),
      );

      const patch = (data) =>
        request.patch(`${BACKEND}/api/webhooks/${hook.id}`, { headers, data });
      // Cannot shorten or clear the secret while V3-only.
      for (const secret of [shortSecret, ""]) {
        const res = await patch({ secret });
        expect(res.status()).toBe(400);
        const text = await res.text();
        expect(text).toContain("48 bytes");
        expect(text).not.toContain(longSecret);
        if (secret) expect(text).not.toContain(secret);
      }

      // Back to `all`: all three headers return.
      const back = await patch({ signatureVersions: "all" });
      expect(back.status()).toBe(200);
      const second = await fire(2);
      expect(second.headers["x-webhook-signature"]).toMatch(/^sha256=/);
      expect(second.headers["x-webhook-signature-v2"]).toMatch(/^sha384=/);
      expect(second.headers["x-webhook-signature-v3"]).toMatch(/^sha384=/);

      // Switching to V3 only with a short stored secret is refused.
      const short = await patch({ secret: shortSecret });
      expect(short.status()).toBe(200);
      const sw = await patch({ signatureVersions: "v3" });
      expect(sw.status()).toBe(400);
      const swText = await sw.text();
      expect(swText).toContain("48 bytes");
      expect(swText).not.toContain(shortSecret);
    } finally {
      await capture.close();
    }
  });
  test("redirects are not followed and the response body is not exposed", async ({
    request,
  }) => {
    const marker = `LEAK-MARKER-${crypto.randomBytes(8).toString("hex")}`;
    let port = 0;
    const seen = [];
    const capture = await startCaptureServer((req, res) => {
      seen.push(req.url);
      res.writeHead(302, {
        Location: `http://host.docker.internal:${port}/followed`,
        "Content-Type": "text/plain",
      });
      res.end(marker);
    });
    port = capture.port;
    try {
      await ensureUser(request, "alice");
      await setUserRole("alice", "admin");
      const headers = { "X-User-Id": "alice", "Content-Type": "application/json" };
      const hook = await request
        .post(`${BACKEND}/api/webhooks`, {
          headers,
          data: { name: "redirector", url: capture.url, kinds: ["assigned"] },
        })
        .then((r) => r.json());
      const fire = await request.post(`${BACKEND}/api/webhooks/${hook.id}/test`, {
        headers,
      });
      expect(fire.status()).toBe(202);
      const rows = await waitForDeliveries(request, "alice", hook.id, 1);
      await new Promise((r) => setTimeout(r, 300));
      expect(seen).toEqual(["/hook"]);
      expect(rows[0].httpStatus).toBe(302);
      expect(rows[0].error).toBe("redirect_not_followed");
      expect(rows[0]).not.toHaveProperty("response");
      expect(JSON.stringify(rows)).not.toContain(marker);
    } finally {
      await capture.close();
    }
  });
});
