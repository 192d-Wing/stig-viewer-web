import { test, expect } from "@playwright/test";
import { loginAs, resetDb, setUserRole, BACKEND } from "./helpers.js";

async function userId(request, name) {
  const r = await request.get(`${BACKEND}/api/users/me`, {
    headers: { "X-User-Id": name },
  });
  return (await r.json()).id;
}

async function grant(request, asUser, assetId, targetUserId, permission) {
  return request.post(`${BACKEND}/api/assets/${assetId}/acl`, {
    headers: { "X-User-Id": asUser, "Content-Type": "application/json" },
    data: { userId: targetUserId, permission },
  });
}

async function revoke(request, asUser, assetId, targetUserId) {
  return request.delete(
    `${BACKEND}/api/assets/${assetId}/acl/${encodeURIComponent(targetUserId)}`,
    { headers: { "X-User-Id": asUser } },
  );
}

async function openRule(page, checklistId, ruleId) {
  await page.goto(`/?checklist=${checklistId}`);
  await page.getByRole("button", { name: "Systems", exact: true }).click();
  await page.getByRole("button", { name: "comments-host" }).click();
  await page.getByRole("button", { name: /edge/i }).first().click();
  await page.getByRole("button", { name: ruleId }).first().click();
}

/**
 * Seed a comment by alice and one by `wid` (granted write, then revoked
 * only when `revokeAfter` is true). Returns ids.
 */
async function postAs(request, user, checklistId, ruleId, body) {
  const r = await request.post(
    `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
    {
      headers: { "X-User-Id": user, "Content-Type": "application/json" },
      data: { body },
    },
  );
  expect(r.status()).toBe(201);
  return r.json();
}

/**
 * Seed: alice's asset + 'edge' checklist, returning the first rule id.
 */
async function seedChecklist(request) {
  const asset = await request
    .post(`${BACKEND}/api/assets`, {
      headers: { "X-User-Id": "alice", "Content-Type": "application/json" },
      data: { name: "comments-host" },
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
  return {
    assetId: asset.id,
    checklistId: checklist.id,
    ruleId: detail.rules[0].id,
  };
}

test.describe("Per-rule comments — API", () => {
  test.beforeEach(async () => {
    await resetDb();
  });

  test("POST creates a comment with userName; GET lists newest-first", async ({
    request,
  }) => {
    const { assetId, checklistId, ruleId } = await seedChecklist(request);
    // Commenting needs `write` on the asset.
    expect(
      (
        await grant(
          request,
          "alice",
          assetId,
          await userId(request, "bob"),
          "write",
        )
      ).ok(),
    ).toBe(true);

    const post1 = await request.post(
      `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
      {
        headers: {
          "X-User-Id": "alice",
          "Content-Type": "application/json",
        },
        data: { body: "first comment" },
      },
    );
    expect(post1.status()).toBe(201);
    const row1 = await post1.json();
    expect(row1.body).toBe("first comment");
    expect(row1.userName).toBeTruthy();
    // user.id is a generated UUID, not the X-User-Id raw value.
    const aliceId = (
      await (
        await request.get(`${BACKEND}/api/users/me`, {
          headers: { "X-User-Id": "alice" },
        })
      ).json()
    ).id;
    expect(row1.userId).toBe(aliceId);
    expect(row1.editedAt).toBeNull();
    expect(row1.id).toBeTruthy();

    // Slight delay so created_at differs and ordering is deterministic.
    await new Promise((r) => setTimeout(r, 50));

    const post2 = await request.post(
      `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
      {
        headers: {
          "X-User-Id": "bob",
          "Content-Type": "application/json",
        },
        data: { body: "second comment" },
      },
    );
    expect(post2.status()).toBe(201);

    // GET — newest first.
    const list = await request
      .get(
        `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
        { headers: { "X-User-Id": "alice" } },
      )
      .then((r) => r.json());
    expect(list).toHaveLength(2);
    expect(list[0].body).toBe("second comment");
    expect(list[1].body).toBe("first comment");
  });

  test("POST with empty body returns 400", async ({ request }) => {
    const { checklistId, ruleId } = await seedChecklist(request);

    const res = await request.post(
      `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
      {
        headers: {
          "X-User-Id": "alice",
          "Content-Type": "application/json",
        },
        data: { body: "   " },
      },
    );
    expect(res.status()).toBe(400);
  });

  test("PATCH updates body + stamps edited_at", async ({ request }) => {
    const { checklistId, ruleId } = await seedChecklist(request);

    const created = await request
      .post(
        `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
        {
          headers: {
            "X-User-Id": "alice",
            "Content-Type": "application/json",
          },
          data: { body: "original" },
        },
      )
      .then((r) => r.json());

    const patched = await request.patch(
      `${BACKEND}/api/comments/${created.id}`,
      {
        headers: {
          "X-User-Id": "alice",
          "Content-Type": "application/json",
        },
        data: { body: "updated text" },
      },
    );
    expect(patched.status()).toBe(200);
    const row = await patched.json();
    expect(row.body).toBe("updated text");
    expect(row.editedAt).not.toBeNull();
  });

  test("PATCH by non-owner returns 403", async ({ request }) => {
    const { checklistId, ruleId } = await seedChecklist(request);

    const created = await request
      .post(
        `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
        {
          headers: {
            "X-User-Id": "alice",
            "Content-Type": "application/json",
          },
          data: { body: "alice owns this" },
        },
      )
      .then((r) => r.json());

    const res = await request.patch(`${BACKEND}/api/comments/${created.id}`, {
      headers: {
        "X-User-Id": "mallory",
        "Content-Type": "application/json",
      },
      data: { body: "tampering" },
    });
    expect(res.status()).toBe(403);
  });

  test("DELETE by owner removes it; non-owner returns 403", async ({
    request,
  }) => {
    const { checklistId, ruleId } = await seedChecklist(request);

    const created = await request
      .post(
        `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
        {
          headers: {
            "X-User-Id": "alice",
            "Content-Type": "application/json",
          },
          data: { body: "to be deleted" },
        },
      )
      .then((r) => r.json());

    // Non-owner cannot delete.
    const badDelete = await request.delete(
      `${BACKEND}/api/comments/${created.id}`,
      { headers: { "X-User-Id": "mallory" } },
    );
    expect(badDelete.status()).toBe(403);

    // Still present.
    const stillThere = await request
      .get(
        `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
        { headers: { "X-User-Id": "alice" } },
      )
      .then((r) => r.json());
    expect(stillThere).toHaveLength(1);

    // Owner deletes.
    const ok = await request.delete(`${BACKEND}/api/comments/${created.id}`, {
      headers: { "X-User-Id": "alice" },
    });
    expect(ok.status()).toBe(204);

    const after = await request
      .get(
        `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
        { headers: { "X-User-Id": "alice" } },
      )
      .then((r) => r.json());
    expect(after).toHaveLength(0);
  });
});

test.describe("Per-rule comments — authorization", () => {
  test.beforeEach(async () => {
    await resetDb();
  });

  test("ungranted and read-only users get 403 on POST; list stays open", async ({
    request,
  }) => {
    const { assetId, checklistId, ruleId } = await seedChecklist(request);
    const url = `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`;
    const as = (u) => ({
      headers: { "X-User-Id": u, "Content-Type": "application/json" },
    });
    expect(
      (
        await grant(
          request,
          "alice",
          assetId,
          await userId(request, "reader"),
          "read",
        )
      ).ok(),
    ).toBe(true);
    await userId(request, "mallory");

    for (const u of ["mallory", "reader"]) {
      const res = await request.post(url, { ...as(u), data: { body: "nope" } });
      expect(res.status(), u).toBe(403);
      expect((await request.get(url, as(u))).status(), u).toBe(200);
    }
    const list = await request.get(url, as("alice")).then((r) => r.json());
    expect(list).toHaveLength(0);

    await setUserRole("audit-admin", "admin");
    const denied = await request
      .get(`${BACKEND}/api/audit/events?action=authz.denied`, as("audit-admin"))
      .then((r) => r.json());
    expect(denied.rows.map((r) => r.detail.route)).toContain(
      "/api/checklists/:id/rules/:rule_id/comments",
    );
  });
});

test.describe("Per-rule comments — UI", () => {
  test.beforeEach(async () => {
    await resetDb();
  });

  test("add, edit, delete a comment from the rule editor", async ({
    page,
    request,
  }) => {
    const { checklistId, ruleId } = await seedChecklist(request);

    await loginAs(page, "alice");
    await page.goto(`/?checklist=${checklistId}`);

    // Navigate via the systems list → asset → checklist.
    await page.getByRole("button", { name: "Systems", exact: true }).click();
    await page.getByRole("button", { name: "comments-host" }).click();
    await page.getByRole("button", { name: /edge/i }).first().click();

    // Open the rule editor.
    await page.getByRole("button", { name: ruleId }).first().click();

    // No comments yet.
    await expect(page.getByText("No comments yet.")).toBeVisible();

    // Add a comment. The testid lives on the Cloudscape Textarea wrapper;
    // its inner textarea is what we actually type into.
    await page
      .getByTestId("rule-comment-input")
      .locator("textarea")
      .fill("hello thread");
    await page.getByTestId("rule-comment-add").click();

    await expect(page.getByText("hello thread")).toBeVisible({
      timeout: 10_000,
    });

    // Edit it.
    await page.getByTestId("rule-comment-edit").first().click();
    // The edit textarea pre-fills with the existing body; clear + retype.
    const textareas = page.locator("textarea");
    // The inline edit textarea is the one that currently has 'hello thread'.
    const editArea = textareas.filter({ hasText: "hello thread" }).first();
    await editArea.fill("edited body");
    await page.getByTestId("rule-comment-save-edit").click();

    await expect(page.getByText("edited body")).toBeVisible({
      timeout: 10_000,
    });
    await expect(page.getByText("(edited)")).toBeVisible();

    // Delete it.
    await page.getByTestId("rule-comment-delete").first().click();
    await expect(page.getByText("edited body")).toHaveCount(0, {
      timeout: 10_000,
    });
    await expect(page.getByText("No comments yet.")).toBeVisible();
  });

  test("a user without write access sees a disabled comment input", async ({
    page,
    request,
  }) => {
    const { assetId, checklistId, ruleId } = await seedChecklist(request);
    expect(
      (
        await grant(
          request,
          "alice",
          assetId,
          await userId(request, "reader"),
          "read",
        )
      ).ok(),
    ).toBe(true);

    await loginAs(page, "reader");
    await page.goto(`/?checklist=${checklistId}`);
    await page.getByRole("button", { name: "Systems", exact: true }).click();
    await page.getByRole("button", { name: "comments-host" }).click();
    await page.getByRole("button", { name: /edge/i }).first().click();
    await page.getByRole("button", { name: ruleId }).first().click();

    await expect(
      page.getByText("You need write access to this system to comment."),
    ).toBeVisible({ timeout: 10_000 });
    await expect(
      page.getByTestId("rule-comment-input").locator("textarea"),
    ).toBeDisabled();
    await expect(page.getByTestId("rule-comment-add")).toBeDisabled();
  });

  test("read-only and write-revoked users see reactions, edit and delete disabled", async ({
    page,
    request,
  }) => {
    const { assetId, checklistId, ruleId } = await seedChecklist(request);
    const wid = await userId(request, "wendy");
    await grant(request, "alice", assetId, wid, "write");
    await postAs(request, "alice", checklistId, ruleId, "alice says hi");
    await postAs(request, "wendy", checklistId, ruleId, "wendy's own note");
    // Downgrade to read: wendy stays the author but loses write.
    expect((await grant(request, "alice", assetId, wid, "read")).ok()).toBe(
      true,
    );

    await loginAs(page, "wendy");
    await openRule(page, checklistId, ruleId);

    const own = page
      .getByTestId("rule-comment")
      .filter({ hasText: "wendy's own note" });
    await expect(own).toBeVisible({ timeout: 10_000 });
    await expect(own.getByTestId("rule-comment-edit")).toBeDisabled();
    await expect(own.getByTestId("rule-comment-delete")).toBeDisabled();
    for (const key of ["thumbs_up", "check", "question"]) {
      const buttons = page.getByTestId(`rule-comment-reaction-${key}`);
      await expect(buttons.first()).toBeVisible();
      expect(await buttons.count()).toBeGreaterThanOrEqual(2);
      for (const b of await buttons.all()) {
        await expect(b).toBeDisabled();
      }
    }
  });

  test("a write revoked after page load shows the write-access message", async ({
    page,
    request,
  }) => {
    const { assetId, checklistId, ruleId } = await seedChecklist(request);
    const wid = await userId(request, "wendy");
    await grant(request, "alice", assetId, wid, "write");
    await postAs(request, "alice", checklistId, ruleId, "alice says hi");

    await loginAs(page, "wendy");
    await openRule(page, checklistId, ruleId);
    await expect(page.getByText("alice says hi")).toBeVisible({
      timeout: 10_000,
    });
    const input = page.getByTestId("rule-comment-input").locator("textarea");
    await expect(input).toBeEnabled();

    // canWrite was fetched at load; revoke behind the page's back.
    expect((await revoke(request, "alice", assetId, wid)).status()).toBe(204);

    // A reaction is refused first, with the friendly message.
    const reactRes = page.waitForResponse(
      (r) => r.url().includes("/reactions") && r.request().method() === "POST",
    );
    await page.getByTestId("rule-comment-reaction-thumbs_up").first().click();
    expect((await reactRes).status()).toBe(403);
    const msg = page.getByText("You need write access to this system.");
    await expect(msg).toBeVisible({ timeout: 10_000 });

    // Reload so the reaction message is gone; the flag is fresh, so the
    // controls are disabled again. Re-stale it by re-granting, loading, then
    // revoking, so the submit below is the only source of the message.
    expect((await grant(request, "alice", assetId, wid, "write")).ok()).toBe(
      true,
    );
    await page.reload();
    await openRule(page, checklistId, ruleId);
    await expect(page.getByText("alice says hi")).toBeVisible({
      timeout: 10_000,
    });
    await expect(msg).toHaveCount(0);
    await expect(input).toBeEnabled();
    expect((await revoke(request, "alice", assetId, wid)).status()).toBe(204);
    await input.fill("too late");
    const postRes = page.waitForResponse(
      (r) => r.url().endsWith("/comments") && r.request().method() === "POST",
    );
    await page.getByTestId("rule-comment-add").click();
    expect((await postRes).status()).toBe(403);
    await expect(msg).toBeVisible({ timeout: 10_000 });
    const list = await request
      .get(
        `${BACKEND}/api/checklists/${checklistId}/rules/${encodeURIComponent(ruleId)}/comments`,
        { headers: { "X-User-Id": "alice" } },
      )
      .then((r) => r.json());
    expect(list).toHaveLength(1);
    expect(list[0].reactions.thumbs_up.count).toBe(0);
  });
});
