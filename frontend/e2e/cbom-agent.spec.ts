import { test, expect, type Page, type Route } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * Feature 0110 — the CBOM agent (post-quantum readiness) in the UI.
 *
 * The business rules this file holds the SPA to (design §5.16, §10.8):
 *   (a) `cbom` is listed on the New Audit page with the "optional" badge and is
 *       never ticked for the user: it runs only when named (explicit-only);
 *   (b) its description is the localized one, in English and in another locale;
 *   (c) ticking it puts `cbom` in the POST /api/audits `types`;
 *   (d) a finished audit that ran cbom shows the PQC readiness card, and says
 *       "No key-establishment, signature, certificate or TLS use found" when
 *       nothing was in scope, never a bare 100;
 *   (e) "Download CycloneDX" gives the stored document with the CycloneDX media
 *       type, and "Download CSV" a CSV; neither shows on an audit without cbom;
 *   (f) the Dashboard average leaves the cbom score out, so a low PQC score
 *       never lowers it;
 *   (g) visual snapshots of the selector, the card and the buttons, per engine.
 *
 * Every API call is mocked through page.route; nothing here needs a backend.
 *
 * Contract for the implementation (test ids this file reads):
 *   agent-checkbox-cbom, agent-optional-cbom (both exist today for every agent),
 *   pqc-readiness (the card), cbom-download-buttons (the buttons' container).
 */

const CYCLONEDX_MEDIA_TYPE = "application/vnd.cyclonedx+json";
const LOCALES_DIR = fileURLToPath(new URL("../src/i18n/locales/", import.meta.url));
const VIEWPORT = { width: 1280, height: 900 };
const SHOT = { animations: "disabled" as const, caret: "hide" as const };

test.use({ viewport: VIEWPORT });

type Json = Record<string, unknown>;

function localeString(lng: string, dotted: string): string | undefined {
  let node: unknown = JSON.parse(readFileSync(`${LOCALES_DIR}${lng}.json`, "utf8"));
  for (const part of dotted.split(".")) {
    node = (node as Record<string, unknown> | undefined)?.[part];
  }
  return typeof node === "string" ? node : undefined;
}

// ── fixtures ──────────────────────────────────────────────────────────────

const ADMIN = { id: "u1", email: "t@example.com", name: "T", role: "admin", created_at: "2026-01-01T00:00:00Z" };

const AGENTS = [
  { id: "cwe", name: "CWE", type: "cwe", description: "CWE audit" },
  { id: "owasp", name: "OWASP", type: "owasp", description: "OWASP audit" },
  {
    id: "cbom",
    name: "CBOM",
    type: "cbom",
    // The server's English text: the selector must show the localized one instead.
    description: "server-side cbom description",
    optional: true,
    explicit_only: true,
  },
];

const CLASS_ZERO = {
  broken: 0, not_approved: 0, cnsa1_interim: 0, cnsa2_restricted: 0,
  hybrid_approved: 0, cnsa2: 0, unknown: 0, not_covered: 0,
};

const READINESS: Json = {
  status: "complete",
  scope: "full",
  policy: { id: "nsa-pp-26-4956", sha256: "a".repeat(64) },
  in_scope_total: 3,
  ready: 1,
  not_ready: 2,
  counts: { ...CLASS_ZERO, cnsa2: 1, cnsa1_interim: 1, not_approved: 1, broken: 1 },
  by_function: {
    key_establishment: { ...CLASS_ZERO, not_approved: 1 },
    signature: { ...CLASS_ZERO, cnsa2: 1, cnsa1_interim: 1 },
    hash: { ...CLASS_ZERO, broken: 1 },
  },
  quantum: { shor_vulnerable: 2, pq: 1, symmetric: 1 },
  shor_vulnerable_key_establishment: 1,
  libraries: 2,
  incomplete_sources: [],
  incomplete_sources_total: 0,
  document: "included",
};

const EMPTY_READINESS: Json = {
  ...READINESS,
  in_scope_total: 0,
  ready: 0,
  not_ready: 0,
  counts: { ...CLASS_ZERO },
  by_function: {},
  quantum: { shor_vulnerable: 0, pq: 0, symmetric: 0 },
  shor_vulnerable_key_establishment: 0,
  libraries: 0,
};

const CBOM_DOCUMENT = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:00000000-0000-4000-8000-000000000001",
  version: 1,
  components: [
    {
      type: "cryptographic-asset",
      "bom-ref": "crypto/algorithm/rsa-2048",
      name: "RSA-2048",
      cryptoProperties: { assetType: "algorithm" },
    },
  ],
});

const CBOM_CSV =
  "bom_ref,name,asset_type,primitive,function,class,quantum,files\n" +
  "crypto/algorithm/rsa-2048,RSA-2048,algorithm,pke,key_establishment,not_approved,shor_vulnerable,src/tls.go\n";

function finding(over: Json): Json {
  return {
    description: "d", recommendation: "r", line_start: 1, line_end: 1,
    severity: "high", category: "CWE-327", file_path: "src/tls.go", ...over,
  };
}

interface AuditFixture {
  types: string[];
  scores: Record<string, number>;
  pqc_readiness?: Json;
}

const AUDITS: Record<string, AuditFixture> = {
  "audit-cbom": { types: ["cwe", "cbom"], scores: { cwe: 60, cbom: 33 }, pqc_readiness: READINESS },
  "audit-cbom-empty": { types: ["cbom"], scores: { cbom: 100 }, pqc_readiness: EMPTY_READINESS },
  "audit-no-cbom": { types: ["cwe"], scores: { cwe: 60 } },
};

function auditBody(id: string): Json {
  const fx = AUDITS[id];
  const now = "2026-12-01T10:00:00Z";
  return {
    id,
    source_id: "src-1",
    source_path: "/home/test/project",
    status: "completed",
    created_at: now,
    completed_at: now,
    types: fx.types,
    scores: fx.scores,
    findings: [
      finding({ id: `${id}-f1`, agent_type: fx.types[0], title: "Weak key exchange" }),
    ],
    ...(fx.pqc_readiness ? { pqc_readiness: fx.pqc_readiness } : {}),
  };
}

// ── mocks ─────────────────────────────────────────────────────────────────

interface Recorder {
  auditPosts: Json[];
  cbomRequests: string[];
}

async function installMocks(page: Page, lng = "en"): Promise<Recorder> {
  const rec: Recorder = { auditPosts: [], cbomRequests: [] };
  await page.addInitScript((l) => {
    localStorage.setItem("vulture_token", "test-token-for-e2e");
    localStorage.setItem("i18nextLng", l);
    // Record the media type of every Blob the page turns into a download URL,
    // so a client-side (fetch + Blob) download can be held to the CycloneDX type.
    const w = window as unknown as { __blobTypes: string[] };
    w.__blobTypes = [];
    const original = URL.createObjectURL.bind(URL);
    URL.createObjectURL = (obj: Blob | MediaSource) => {
      if (obj instanceof Blob) w.__blobTypes.push(obj.type);
      return original(obj);
    };
  }, lng);
  await page.route(/fonts\.(googleapis|gstatic)\.com/, (route) => route.abort());
  await page.route(/\/api\//, (route) => routeApi(route, rec));
  return rec;
}

async function routeApi(route: Route, rec: Recorder) {
  const req = route.request();
  const url = new URL(req.url());
  const path = url.pathname;
  const json = (body: unknown, status = 200) =>
    route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });

  if (path === "/api/auth/me") return json(ADMIN);
  if (path === "/api/agents") return json(AGENTS);
  if (path === "/api/sources" && req.method() === "POST") {
    return json({ id: "src-1", type: "local", path: "/home/test/project", file_count: 10, created_at: "2026-12-01T10:00:00Z" }, 201);
  }
  if (path === "/api/audits/cache") return json({ cached: false });
  if (path === "/api/audits" && req.method() === "POST") {
    const body = req.postDataJSON() as Json;
    rec.auditPosts.push(body);
    return json({ id: "audit-new", source_id: "src-1", status: "pending", types: body.types, created_at: "2026-12-01T10:00:00Z" }, 201);
  }
  if (path.endsWith("/stream-token")) return json({ stream_token: "tok" });
  if (/^\/api\/audits\/[0-9a-z-]+\/stream$/.test(path)) {
    return route.fulfill({ status: 200, contentType: "text/event-stream", body: "" });
  }
  const cbomMatch = /^\/api\/audits\/([0-9a-z-]+)\/cbom$/.exec(path);
  if (cbomMatch) return routeCbom(route, rec, cbomMatch[1], url.searchParams.get("format"));
  const auditMatch = /^\/api\/audits\/([0-9a-z-]+)$/.exec(path);
  if (auditMatch && AUDITS[auditMatch[1]]) return json(auditBody(auditMatch[1]));
  return json([]);
}

function routeCbom(route: Route, rec: Recorder, id: string, format: string | null) {
  rec.cbomRequests.push(format ? `${id}?format=${format}` : id);
  if (!AUDITS[id]?.types.includes("cbom")) {
    return route.fulfill({ status: 404, contentType: "application/json", body: JSON.stringify({ reason: "not_requested" }) });
  }
  if (format === "csv") {
    return route.fulfill({
      status: 200,
      contentType: "text/csv; charset=utf-8",
      headers: { "Content-Disposition": `attachment; filename="vulture-cbom-${id}.csv"` },
      body: CBOM_CSV,
    });
  }
  return route.fulfill({ status: 200, contentType: CYCLONEDX_MEDIA_TYPE, body: CBOM_DOCUMENT });
}

// ── page helpers ──────────────────────────────────────────────────────────

const cbomTile = (page: Page) => page.getByTestId("agent-checkbox-cbom");
const readinessCard = (page: Page) => page.getByTestId("pqc-readiness");
const downloadButtons = (page: Page) => page.getByTestId("cbom-download-buttons");
const control = (page: Page, name: string) =>
  page.getByRole("button", { name }).or(page.getByRole("link", { name }));

async function openNewAudit(page: Page) {
  await page.goto("/audit");
  await expect(cbomTile(page)).toBeVisible({ timeout: 10_000 });
}

async function submitWith(page: Page, agents: string[]) {
  await page.getByTestId("source-type-local").click();
  await page.getByTestId("source-url-input").fill("/home/test/project");
  for (const a of agents) await page.getByTestId(`agent-checkbox-${a}`).click();
  await page.getByTestId("audit-submit-button").click();
  await page.waitForURL("**/audit/audit-new", { timeout: 10_000 });
}

async function openAudit(page: Page, id: string) {
  await page.goto(`/audit/${id}`);
  await expect(page.getByText("Completed", { exact: true }).first()).toBeVisible({ timeout: 10_000 });
}

async function blobTypes(page: Page): Promise<string[]> {
  return page.evaluate(() => (window as unknown as { __blobTypes: string[] }).__blobTypes);
}

/**
 * The downloaded file must carry the media type the server sent. A client-side
 * download (fetch + Blob) is held to the Blob's type; a direct link must point
 * at the /cbom endpoint itself, so the type is the server's own.
 */
async function expectDownloadType(
  page: Page,
  downloadUrl: string,
  format: string | null,
  checkBlobTypes: (types: string[]) => void,
) {
  if (downloadUrl.startsWith("blob:")) {
    checkBlobTypes(await blobTypes(page));
    return;
  }
  const url = new URL(downloadUrl);
  expect(url.pathname).toBe("/api/audits/audit-cbom/cbom");
  expect(url.searchParams.get("format")).toBe(format);
}

// ── (a)-(c) New Audit page ────────────────────────────────────────────────

test.describe("0110 — cbom on the New Audit page", () => {
  test("cbom is listed with the optional badge and is not preselected", async ({ page }) => {
    const rec = await installMocks(page);
    await openNewAudit(page);

    await expect(page.getByTestId("agent-optional-cbom")).toBeVisible();

    // Submitting with another agent ticked must not carry cbom along.
    await submitWith(page, ["cwe"]);
    expect(rec.auditPosts).toHaveLength(1);
    expect(rec.auditPosts[0].types).toEqual(["cwe"]);
  });

  for (const lng of ["en", "de"]) {
    test(`cbom shows its localized description (${lng})`, async ({ page }) => {
      const desc = localeString(lng, "audit.cbomDesc");
      expect(desc, `audit.cbomDesc missing from ${lng}.json`).toBeTruthy();
      if (lng !== "en") expect(desc).not.toBe(localeString("en", "audit.cbomDesc"));

      await installMocks(page, lng);
      await openNewAudit(page);
      await expect(cbomTile(page)).toContainText(desc!);
      await expect(cbomTile(page)).not.toContainText("server-side cbom description");
    });
  }

  test("ticking cbom puts it in the POST /api/audits types", async ({ page }) => {
    const rec = await installMocks(page);
    await openNewAudit(page);
    await submitWith(page, ["cwe", "cbom"]);
    expect(rec.auditPosts).toHaveLength(1);
    expect([...(rec.auditPosts[0].types as string[])].sort()).toEqual(["cbom", "cwe"]);
  });
});

// ── (d)-(e) results page ──────────────────────────────────────────────────

test.describe("0110 — PQC readiness on the results page", () => {
  test("a finished cbom audit shows the readiness card", async ({ page }) => {
    await installMocks(page);
    await openAudit(page, "audit-cbom");
    await expect(readinessCard(page)).toBeVisible();
    await expect(readinessCard(page)).toContainText("33");
  });

  test("nothing in scope reads as such, not as a bare 100", async ({ page }) => {
    await installMocks(page);
    await openAudit(page, "audit-cbom-empty");
    await expect(readinessCard(page)).toContainText(
      "No key-establishment, signature, certificate or TLS use found",
    );
  });

  test("an audit without cbom shows neither the card nor the download buttons", async ({ page }) => {
    await installMocks(page);
    await openAudit(page, "audit-no-cbom");
    await expect(page.getByRole("button", { name: "Export Report" })).toBeVisible();
    await expect(readinessCard(page)).toHaveCount(0);
    await expect(downloadButtons(page)).toHaveCount(0);
    await expect(control(page, "Download CycloneDX")).toHaveCount(0);
    await expect(control(page, "Download CSV")).toHaveCount(0);
  });

  test("Download CycloneDX gives the stored document with the CycloneDX media type", async ({ page }) => {
    const rec = await installMocks(page);
    await openAudit(page, "audit-cbom");

    await expect(control(page, "Download CycloneDX")).toBeVisible();
    const download = page.waitForEvent("download");
    await control(page, "Download CycloneDX").click();
    const file = await download;

    expect(rec.cbomRequests).toContain("audit-cbom");
    expect(file.suggestedFilename()).toMatch(/\.json$/);
    expect(await readFile((await file.path())!, "utf8")).toBe(CBOM_DOCUMENT);
    await expectDownloadType(page, file.url(), null, (types) =>
      expect(types).toContain(CYCLONEDX_MEDIA_TYPE));
  });

  test("Download CSV gives a CSV", async ({ page }) => {
    const rec = await installMocks(page);
    await openAudit(page, "audit-cbom");

    await expect(control(page, "Download CSV")).toBeVisible();
    const download = page.waitForEvent("download");
    await control(page, "Download CSV").click();
    const file = await download;

    expect(rec.cbomRequests).toContain("audit-cbom?format=csv");
    expect(file.suggestedFilename()).toMatch(/\.csv$/);
    expect(await readFile((await file.path())!, "utf8")).toBe(CBOM_CSV);
    await expectDownloadType(page, file.url(), "csv", (types) =>
      expect(types.some((t) => /^text\/csv/.test(t)), `blob types: ${types.join(", ")}`).toBe(true));
  });
});

// ── (f) Dashboard ─────────────────────────────────────────────────────────

test.describe("0110 — the Dashboard average leaves cbom out", () => {
  test("a cbom score does not change an audit's average", async ({ page }) => {
    await installMocks(page);
    const now = "2026-12-01T10:00:00Z";
    const row = (id: string, types: string[], scores: Record<string, number>) => ({
      id, source_id: "src-1", status: "completed", types, scores,
      created_at: now, completed_at: now,
    });
    // Registered after installMocks, so it is matched first.
    await page.route(/\/api\/audits\?/, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([
          row("audit-with-cbom", ["cwe", "owasp", "cbom"], { cwe: 60, owasp: 80, cbom: 0 }),
          row("audit-without-cbom", ["cwe", "owasp"], { cwe: 60, owasp: 80 }),
        ]),
      }),
    );
    await page.goto("/");

    const withCbom = page.locator('a[href="/audit/audit-with-cbom"]');
    const without = page.locator('a[href="/audit/audit-without-cbom"]');
    await expect(without).toContainText("70%", { timeout: 10_000 });
    await expect(withCbom).toContainText("70%");
    await expect(withCbom).not.toContainText("47%");
  });
});

// ── (g) visual snapshots, one baseline per engine ─────────────────────────

test.describe("0110 — visual snapshots", () => {
  test("the selector with cbom", async ({ page }) => {
    await installMocks(page);
    await openNewAudit(page);
    await expect(page.getByTestId("audit-type-selector")).toHaveScreenshot("cbom-selector.png", SHOT);
  });

  test("the readiness card", async ({ page }) => {
    await installMocks(page);
    await openAudit(page, "audit-cbom");
    await expect(readinessCard(page)).toHaveScreenshot("pqc-readiness-card.png", SHOT);
  });

  test("the download buttons", async ({ page }) => {
    await installMocks(page);
    await openAudit(page, "audit-cbom");
    await expect(downloadButtons(page)).toHaveScreenshot("cbom-download-buttons.png", SHOT);
  });
});
