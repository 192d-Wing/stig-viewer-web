import { test, expect } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { loginAs, resetDb, setUserRole, BACKEND } from "./helpers.js";

// Host that passes URL validation but never resolves (RFC 6761 .invalid).
// The reqwest POST errors out and the
// delivery row gets written with a populated `error` column — that's
// what we assert on below.
const UNREACHABLE_URL = "http://webhook-unreachable.invalid/webhook";

async function ensureUser(request, name) {
  const res = await request.get(`${BACKEND}/api/users/me`, {
    headers: { "X-User-Id": name },
  });
  expect(res.ok()).toBe(true);
  return (await res.json()).id;
}

/**
 * Poll the deliveries endpoint until at least `min` rows are present or
 * the timeout fires. The webhook fan-out runs in a spawned task, so the
 * row may not exist the instant the PATCH/test returns.
 */
async function waitForDeliveries(request, adminName, webhookId, min = 1, timeoutMs = 5000) {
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
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`waitForDeliveries: never reached ${min} rows`);
}

test.describe("Outbound webhooks", () => {
  test.beforeEach(async () => {
    await resetDb();
  });

  test("API: non-admin GET /api/webhooks is 403", async ({ request }) => {
    await ensureUser(request, "alice");
    const res = await request.get(`${BACKEND}/api/webhooks`, {
      headers: { "X-User-Id": "alice" },
    });
    expect(res.status()).toBe(403);
  });

  test("API: admin can CRUD webhooks", async ({ request }) => {
    await ensureUser(request, "alice");
    await setUserRole("alice", "admin");

    // Create with no kinds → defaults to ['assigned'].
    const created = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "Slack #sec", url: "https://example.invalid/hook" },
      })
      .then((r) => {
        expect(r.status()).toBe(201);
        return r.json();
      });
    expect(created.id).toBeTruthy();
    expect(created.kinds).toEqual(["assigned"]);
    expect(created.enabled).toBe(true);
    expect(created.signatureVersions).toBe("all");

    // List returns the freshly-created row.
    const listed = await request
      .get(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice" },
      })
      .then((r) => r.json());
    expect(listed.length).toBe(1);
    expect(listed[0].name).toBe("Slack #sec");
    expect(listed[0].signatureVersions).toBe("all");

    // PATCH partial update — flip enabled and rename.
    const updated = await request
      .patch(`${BACKEND}/api/webhooks/${created.id}`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "Slack #incidents", enabled: false },
      })
      .then((r) => {
        expect(r.status()).toBe(200);
        return r.json();
      });
    expect(updated.name).toBe("Slack #incidents");
    expect(updated.enabled).toBe(false);
    expect(updated.url).toBe("https://example.invalid/hook");

    // 400 on bad URL.
    const badRes = await request.post(`${BACKEND}/api/webhooks`, {
      headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
      data: { name: "x", url: "ftp://no" },
    });
    expect(badRes.status()).toBe(400);

    // 404 on update of a non-existent id.
    const missingRes = await request.patch(
      `${BACKEND}/api/webhooks/does-not-exist`,
      {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "nope" },
      },
    );
    expect(missingRes.status()).toBe(404);

    // DELETE.
    const delRes = await request.delete(
      `${BACKEND}/api/webhooks/${created.id}`,
      { headers: { "X-User-Id": "alice" } },
    );
    expect(delRes.status()).toBe(204);

    const after = await request
      .get(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice" },
      })
      .then((r) => r.json());
    expect(after.length).toBe(0);
  });

  test("API: webhook responses never carry the secret; signed tracks set, kept and cleared", async ({
    request,
  }) => {
    await ensureUser(request, "alice");
    await setUserRole("alice", "admin");
    const secret = `s-${randomBytes(16).toString("hex")}`;
    const headers = { "X-User-Id": "alice", "Content-Type": "application/json" };
    const createRes = await request.post(`${BACKEND}/api/webhooks`, {
      headers,
      data: { name: "Write-only secret", url: "https://example.invalid/wo", secret },
    });
    expect(createRes.status()).toBe(201);
    const createdText = await createRes.text();
    expect(createdText).not.toContain(secret);
    const created = JSON.parse(createdText);
    expect(created.signed).toBe(true);
    expect(created).not.toHaveProperty("secret");

    const listText = await request
      .get(`${BACKEND}/api/webhooks`, { headers })
      .then((r) => r.text());
    expect(listText).not.toContain(secret);
    expect(JSON.parse(listText)[0].signed).toBe(true);

    const kept = await request.patch(`${BACKEND}/api/webhooks/${created.id}`, {
      headers,
      data: { enabled: false },
    });
    const keptText = await kept.text();
    expect(keptText).not.toContain(secret);
    expect(JSON.parse(keptText).signed).toBe(true);

    const cleared = await request.patch(`${BACKEND}/api/webhooks/${created.id}`, {
      headers,
      data: { secret: "" },
    });
    expect(JSON.parse(await cleared.text()).signed).toBe(false);
  });

  async function seedSignedHook(request, name, secret = randomBytes(16).toString("hex")) {
    await ensureUser(request, "alice");
    await setUserRole("alice", "admin");
    const hook = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name, url: "https://example.invalid/ui", secret },
      })
      .then((r) => r.json());
    return hook;
  }

  async function openEdit(page, name) {
    await loginAs(page, "alice");
    await page.goto("/?view=admin");
    await expect(page.getByText(name).first()).toBeVisible();
    await page.getByRole("button", { name: "Edit" }).first().click();
  }

  const signedNow = async (request, id) =>
    (
      await request
        .get(`${BACKEND}/api/webhooks`, { headers: { "X-User-Id": "alice" } })
        .then((r) => r.json())
    ).find((w) => w.id === id).signed;

  const isPatch = (r) => r.method() === "PATCH" && r.url().includes("/api/webhooks/");

  test("UI: editing a signed webhook without a new secret keeps it signed", async ({
    page,
    request,
  }) => {
    const hook = await seedSignedHook(request, "Keep me signed");
    await openEdit(page, "Keep me signed");
    // The admin page also has a policy form with a "Name" field, so target
    // the webhook form's Name input by its placeholder.
    await page.getByPlaceholder("Slack #security").fill("Renamed hook");
    const patched = page.waitForRequest(isPatch);
    await page.getByRole("button", { name: "Save" }).click();
    expect(Object.keys((await patched).postDataJSON())).not.toContain("secret");
    await expect(page.getByText("Renamed hook")).toBeVisible();
    expect(await signedNow(request, hook.id)).toBe(true);
  });

  test("UI: removing the secret on edit makes the webhook unsigned", async ({
    page,
    request,
  }) => {
    const hook = await seedSignedHook(request, "Drop my secret");
    await openEdit(page, "Drop my secret");
    await page.getByTestId("webhook-clear-secret").locator("input").check();
    const patched = page.waitForRequest(isPatch);
    await page.getByRole("button", { name: "Save" }).click();
    expect((await patched).postDataJSON().secret).toBe("");
    await expect(page.getByTestId(`webhook-signed-${hook.id}`)).toHaveText("Unsigned");
    expect(await signedNow(request, hook.id)).toBe(false);
  });

  test("UI: entering a new secret on edit rotates it and stays signed", async ({
    page,
    request,
  }) => {
    const hook = await seedSignedHook(request, "Rotate my secret");
    await openEdit(page, "Rotate my secret");
    const fresh = randomBytes(16).toString("hex");
    await page.getByLabel("Secret", { exact: true }).fill(fresh);
    const patched = page.waitForRequest(isPatch);
    await page.getByRole("button", { name: "Save" }).click();
    expect((await patched).postDataJSON().secret).toBe(fresh);
    await expect(page.getByTestId(`webhook-signed-${hook.id}`)).toHaveText("Signed");
    expect(await signedNow(request, hook.id)).toBe(true);
  });

  async function pickSignatureVersions(page, option) {
    await page.getByTestId("webhook-signature-versions-select").click();
    await page.getByRole("option", { name: option }).click();
  }

  test("UI: switching a webhook with a 64-byte secret to V3 only shows the badge", async ({
    page,
    request,
  }) => {
    const hook = await seedSignedHook(
      request,
      "Go V3 only",
      randomBytes(48).toString("base64"),
    );
    await openEdit(page, "Go V3 only");
    await pickSignatureVersions(page, "V3 only (CNSA 2.0)");
    const patched = page.waitForRequest(isPatch);
    await page.getByRole("button", { name: "Save" }).click();
    expect((await patched).postDataJSON().signatureVersions).toBe("v3");
    await expect(page.getByTestId(`webhook-sigver-${hook.id}`)).toHaveText("V3 only");
    const listed = await request
      .get(`${BACKEND}/api/webhooks`, { headers: { "X-User-Id": "alice" } })
      .then((r) => r.json());
    expect(listed.find((w) => w.id === hook.id).signatureVersions).toBe("v3");
  });

  test("UI: switching a webhook with a short stored secret to V3 only shows the server's 400", async ({
    page,
    request,
  }) => {
    const hook = await seedSignedHook(request, "Too short for V3");
    await openEdit(page, "Too short for V3");
    await pickSignatureVersions(page, "V3 only (CNSA 2.0)");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByText(/at least 48 bytes/).first()).toBeVisible();
    await expect(page.getByTestId(`webhook-sigver-${hook.id}`)).toHaveCount(0);
    const listed = await request
      .get(`${BACKEND}/api/webhooks`, { headers: { "X-User-Id": "alice" } })
      .then((r) => r.json());
    expect(listed.find((w) => w.id === hook.id).signatureVersions).toBe("all");
  });

  test("API: webhook create, update and delete leave audit rows without the URL or secret", async ({
    request,
  }) => {
    await ensureUser(request, "alice");
    await setUserRole("alice", "admin");
    const url = `https://example.invalid/hook/${Date.now()}-path-credential`;
    const secret = `s-${randomBytes(16).toString("hex")}`;
    const created = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "Audited hook", url, secret },
      })
      .then((r) => r.json());
    await request.patch(`${BACKEND}/api/webhooks/${created.id}`, {
      headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
      data: { enabled: false },
    });
    await request.delete(`${BACKEND}/api/webhooks/${created.id}`, {
      headers: { "X-User-Id": "alice" },
    });

    const rowsFor = async (action) =>
      (
        await request
          .get(`${BACKEND}/api/audit/events?action=${action}`, {
            headers: { "X-User-Id": "alice" },
          })
          .then((r) => r.json())
      ).rows;
    const all = [];
    for (const action of ["webhook.create", "webhook.update", "webhook.delete"]) {
      const rows = await rowsFor(action);
      expect(rows.length).toBe(1);
      expect(rows[0].outcome).toBe("ok");
      expect(rows[0].detail.webhookId).toBe(created.id);
      if (action !== "webhook.delete") {
        expect(rows[0].detail.signatureVersions).toBe("all");
      }
      all.push(...rows);
    }
    expect(all[1].detail.changed).toEqual(["enabled"]);
    const text = JSON.stringify(all);
    expect(text).not.toContain(url);
    expect(text).not.toContain(secret);
    expect(text).not.toContain("Audited hook");
  });

  test("API: assigning a rule produces a delivery row", async ({ request }) => {
    // Promote alice to admin so she can create webhooks. She also owns
    // the asset/checklist for the assignment side of the test.
    await ensureUser(request, "alice");
    const bob = await ensureUser(request, "bob");
    await setUserRole("alice", "admin");

    // A webhook pointed at an unreachable host. The POST will fail, but
    // a webhook_deliveries row with an `error` column still gets written
    // — that's the signal the dispatch path actually ran.
    const hook = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: {
          name: "test-hook",
          url: UNREACHABLE_URL,
          kinds: ["assigned"],
        },
      })
      .then((r) => r.json());

    // Seed asset + checklist + first rule open, assigned to bob.
    const asset = await request
      .post(`${BACKEND}/api/assets`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "webhook-host" },
      })
      .then((r) => r.json());
    const checklist = await request
      .post(`${BACKEND}/api/assets/${asset.id}/checklists`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { stigId: "edge" },
      })
      .then((r) => r.json());
    const detail = await request
      .get(`${BACKEND}/api/checklists/${checklist.id}`, {
        headers: { "X-User-Id": "alice" },
      })
      .then((r) => r.json());
    const ruleId = detail.rules[0].id;
    const patchRes = await request.patch(
      `${BACKEND}/api/checklists/${checklist.id}/rules/${encodeURIComponent(ruleId)}`,
      {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: {
          status: "open",
          assigneeId: bob,
          dueDate: "2026-12-31",
        },
      },
    );
    expect(patchRes.ok()).toBe(true);

    const rows = await waitForDeliveries(request, "alice", hook.id, 1);
    const row = rows[0];
    expect(row.kind).toBe("assigned");
    // DNS failure → error category populated, http_status null.
    expect(["connect", "timeout"]).toContain(row.error);
    expect(row).not.toHaveProperty("response");
    expect(row.httpStatus).toBeNull();
    // Payload is the Slack-shaped JSON we generated server-side.
    expect(row.payload).toContain("assigned to");
    expect(row.payload).toContain("webhook-host");
  });

  test("API: webhook URL must not target loopback/link-local/metadata", async ({
    request,
  }) => {
    await ensureUser(request, "alice");
    await setUserRole("alice", "admin");
    const headers = { "X-User-Id": "alice", "Content-Type": "application/json" };
    const blocked = [
      "http://127.0.0.1:1/x",
      "http://localhost/x",
      "http://a.localhost/x",
      "http://2130706433/",
      "http://0x7f.1/",
      "http://[::1]/",
      "http://[::ffff:127.0.0.1]/",
      "http://169.254.169.254/latest/meta-data/",
      "http://[fd00:ec2::254]/",
      "http://0.0.0.0/",
    ];
    for (const url of blocked) {
      const res = await request.post(`${BACKEND}/api/webhooks`, {
        headers,
        data: { name: "blocked", url },
      });
      expect(res.status(), url).toBe(400);
    }
    for (const url of ["http://10.1.2.3/hook", "http://[fd00::1]/hook"]) {
      const res = await request.post(`${BACKEND}/api/webhooks`, {
        headers,
        data: { name: "private-ok", url },
      });
      expect(res.status(), url).toBe(201);
    }
    const hook = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers,
        data: { name: "patch-me", url: "https://example.invalid/hook" },
      })
      .then((r) => r.json());
    const patchRes = await request.patch(`${BACKEND}/api/webhooks/${hook.id}`, {
      headers,
      data: { url: "http://127.0.0.1/" },
    });
    expect(patchRes.status()).toBe(400);
    const list = await request
      .get(`${BACKEND}/api/webhooks`, { headers })
      .then((r) => r.json());
    expect(list.find((h) => h.id === hook.id).url).toBe(
      "https://example.invalid/hook",
    );
  });

  test("API: disabled webhooks do not receive events", async ({ request }) => {
    await ensureUser(request, "alice");
    const bob = await ensureUser(request, "bob");
    await setUserRole("alice", "admin");

    const hook = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "off", url: UNREACHABLE_URL, kinds: ["assigned"] },
      })
      .then((r) => r.json());
    // Disable it.
    await request.patch(`${BACKEND}/api/webhooks/${hook.id}`, {
      headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
      data: { enabled: false },
    });

    // Drive an assignment.
    const asset = await request
      .post(`${BACKEND}/api/assets`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "disabled-host" },
      })
      .then((r) => r.json());
    const checklist = await request
      .post(`${BACKEND}/api/assets/${asset.id}/checklists`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { stigId: "edge" },
      })
      .then((r) => r.json());
    const detail = await request
      .get(`${BACKEND}/api/checklists/${checklist.id}`, {
        headers: { "X-User-Id": "alice" },
      })
      .then((r) => r.json());
    const ruleId = detail.rules[0].id;
    await request.patch(
      `${BACKEND}/api/checklists/${checklist.id}/rules/${encodeURIComponent(ruleId)}`,
      {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { status: "open", assigneeId: bob },
      },
    );

    // Give the dispatcher a generous window to *not* deliver.
    await new Promise((r) => setTimeout(r, 1000));
    const rows = await request
      .get(`${BACKEND}/api/webhooks/${hook.id}/deliveries`, {
        headers: { "X-User-Id": "alice" },
      })
      .then((r) => r.json());
    expect(rows.length).toBe(0);
  });

  test("API: /test endpoint creates a delivery row", async ({ request }) => {
    await ensureUser(request, "alice");
    await setUserRole("alice", "admin");

    const hook = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "manual-test", url: UNREACHABLE_URL },
      })
      .then((r) => r.json());

    const testRes = await request.post(
      `${BACKEND}/api/webhooks/${hook.id}/test`,
      { headers: { "X-User-Id": "alice" } },
    );
    expect([200, 202, 204]).toContain(testRes.status());

    const rows = await waitForDeliveries(request, "alice", hook.id, 1);
    expect(rows[0].kind).toBe("assigned");
    expect(rows[0].error).toBeTruthy();
    expect(rows[0].payload).toContain("SV-TEST");
  });

  test("API: non-admin cannot hit /test or /deliveries", async ({ request }) => {
    await ensureUser(request, "alice");
    await ensureUser(request, "mallory");
    await setUserRole("alice", "admin");

    const hook = await request
      .post(`${BACKEND}/api/webhooks`, {
        headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
        data: { name: "guarded", url: UNREACHABLE_URL },
      })
      .then((r) => r.json());

    const t = await request.post(`${BACKEND}/api/webhooks/${hook.id}/test`, {
      headers: { "X-User-Id": "mallory" },
    });
    expect(t.status()).toBe(403);

    const d = await request.get(
      `${BACKEND}/api/webhooks/${hook.id}/deliveries`,
      { headers: { "X-User-Id": "mallory" } },
    );
    expect(d.status()).toBe(403);
  });
});
