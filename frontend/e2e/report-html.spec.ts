import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * Feature 0113 — the HTML report `vulture check` and `vulture scan` write
 * (plan §3, §4 P1–P8), checked in every browser project.
 *
 * The pages are the Go goldens of TestHTMLGolden0113
 * (backend/pkg/report/html_0113_test.go), loaded by file:// URL from
 * e2e/fixtures/report-html; record them with
 *   cd backend && go test ./pkg/report/ -run TestHTMLGolden0113 -update-html
 * Nothing here uses the dev server or baseURL. The page carries no script and
 * a CSP of `default-src 'none'; style-src 'unsafe-inline'`.
 *
 *   P1 axe-core: no violation (WCAG 2.0/2.1/2.2 A and AA, best practice), light and dark
 *   P2 keyboard: Tab reaches the skip link first, Enter moves to #findings, a
 *      file's <details> folds with Enter and Space, the focus ring shows
 *   P3 a contents link brings its file section into view
 *   P4 375px wide: no page-level horizontal scroll; a snippet scrolls in its <pre>
 *   P5 200% zoom (640 CSS px at deviceScaleFactor 2): no clipped text, no overlap
 *   P6 print: every <details> shows its content, no background colour
 *   P7 no request leaves the page: only the file itself is loaded
 *   P8 visual snapshots, light and dark (recorded with `make e2e-ui-update`)
 *
 * P1, P7 and P8 share one load per page and colour scheme.
 */

const PAGES = [
  "check_full",
  "check_full_empty",
  "check_changed",
  "scan_audit",
] as const;
type PageName = (typeof PAGES)[number];
type Scheme = "light" | "dark";
const SCHEMES: readonly Scheme[] = ["light", "dark"];

function fixtureURL(name: PageName): string {
  return new URL(`./fixtures/report-html/${name}.html`, import.meta.url).href;
}

// open loads the golden page name, in colorScheme when one is given.
async function open(
  page: Page,
  name: PageName,
  colorScheme?: Scheme,
): Promise<void> {
  if (colorScheme) await page.emulateMedia({ colorScheme });
  await page.goto(fixtureURL(name));
}

// expectNoHorizontalScroll fails when the page itself scrolls sideways.
async function expectNoHorizontalScroll(page: Page): Promise<void> {
  const sizes = await page.evaluate(() => ({
    scroll: document.documentElement.scrollWidth,
    client: document.documentElement.clientWidth,
  }));
  expect(sizes.scroll, JSON.stringify(sizes)).toBeLessThanOrEqual(sizes.client);
}

test.use({ viewport: { width: 1280, height: 900 } });

test.beforeAll(() => {
  const missing = PAGES.filter(
    (name) => !existsSync(fileURLToPath(fixtureURL(name))),
  );
  expect(
    missing,
    "golden pages missing: cd backend && go test ./pkg/report/ -run TestHTMLGolden0113 -update-html",
  ).toEqual([]);
});

// WebKit moves Tab between form controls only; Alt+Tab also reaches links.
function tabKey(browserName: string): string {
  return browserName === "webkit" ? "Alt+Tab" : "Tab";
}

test.describe("P1 accessibility, P7 no request, P8 visual snapshot", () => {
  // axe is injected by page.evaluate; the page's CSP must not refuse it.
  test.use({ bypassCSP: true });
  for (const name of PAGES) {
    for (const colorScheme of SCHEMES) {
      test(`${name}, ${colorScheme}: P1 no axe violations, P7 only the file is loaded, P8 snapshot`, async ({
        page,
      }) => {
        const requests: string[] = [];
        page.on("request", (r) => requests.push(r.url()));
        await open(page, name, colorScheme);
        await expect(page.locator("h1")).toHaveText("Vulture report");

        const results = await new AxeBuilder({ page })
          .withTags([
            "wcag2a",
            "wcag2aa",
            "wcag21a",
            "wcag21aa",
            "wcag22aa",
            "best-practice",
          ])
          .analyze();
        const found = results.violations.map((v) => ({
          id: v.id,
          impact: v.impact,
          targets: v.nodes.map((n) => n.target.join(" ")),
        }));
        expect(found, "P1 axe violations").toEqual([]);

        await expect(page).toHaveScreenshot(`${name}-${colorScheme}.png`, {
          animations: "disabled",
          caret: "hide",
          fullPage: false,
        });

        // Print styles may name resources of their own; none may load.
        await page.emulateMedia({ media: "print" });
        await expect(page.locator("h1")).toHaveText("Vulture report");
        // Firefox reports no request for a file:// navigation, so the page's
        // own URL may or may not be listed; nothing else may be.
        expect(
          requests.filter((u) => u !== fixtureURL(name)),
          "P7 requests that left the page",
        ).toEqual([]);
      });
    }
  }
});

test.describe("P2 keyboard", () => {
  test("Tab reaches the skip link first and Enter moves to the findings", async ({
    page,
    browserName,
  }) => {
    await open(page, "check_full");
    await page.keyboard.press(tabKey(browserName));
    const focused = page.locator(":focus");
    await expect(focused).toHaveText("Skip to findings");
    await expect(focused).toHaveAttribute("href", "#findings");

    const ring = await focused.evaluate((el) => {
      const s = getComputedStyle(el);
      return {
        style: s.outlineStyle,
        width: parseFloat(s.outlineWidth),
        shadow: s.boxShadow,
      };
    });
    expect(
      (ring.style !== "none" && ring.width > 0) || ring.shadow !== "none",
      `focus ring: ${JSON.stringify(ring)}`,
    ).toBe(true);

    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/#findings$/);
    await expect(page.locator("main#findings")).toBeInViewport();
  });

  test("a file's details fold with Enter and Space", async ({ page }) => {
    await open(page, "check_full");
    // The file's own <details> is the first in its section; the locator must
    // not depend on [open], which the test toggles.
    const details = page
      .locator('main section[id^="file-"]')
      .first()
      .locator("details")
      .first();
    await expect(details).toBeVisible();
    const summary = details.locator(":scope > summary");

    await expect(details).toHaveAttribute("open");
    await summary.focus();
    await expect(summary).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(details).not.toHaveAttribute("open");
    await page.keyboard.press("Space");
    await expect(details).toHaveAttribute("open");
  });
});

test.describe("P3 contents", () => {
  test("a contents link brings its file section into view", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1280, height: 500 });
    await open(page, "check_full");
    const links = page.locator(
      'nav[aria-label="Files with findings"] a[href^="#file-"]',
    );
    expect(await links.count()).toBeGreaterThan(1);
    const last = links.last();
    const href = (await last.getAttribute("href")) ?? "";
    await last.click();
    await expect(page).toHaveURL(new RegExp(`${href}$`));
    await expect(page.locator(`section${href}`)).toBeInViewport();
  });
});

test.describe("P4 narrow screen", () => {
  test.use({ viewport: { width: 375, height: 800 } });
  for (const name of PAGES) {
    test(`${name}: no page-level horizontal scroll`, async ({ page }) => {
      await open(page, name);
      await expectNoHorizontalScroll(page);
      const overflow = await page
        .locator("pre")
        .evaluateAll((pres) => pres.map((p) => getComputedStyle(p).overflowX));
      for (const o of overflow) {
        expect(["auto", "scroll"]).toContain(o);
      }
    });
  }
});

test.describe("P5 200% zoom", () => {
  test.use({ viewport: { width: 640, height: 900 }, deviceScaleFactor: 2 });
  for (const name of PAGES) {
    test(`${name}: no clipped text, nothing overlaps`, async ({ page }) => {
      await open(page, name);

      const clipped = await page.evaluate(() => {
        const out: string[] = [];
        for (const el of Array.from(
          document.body.querySelectorAll<HTMLElement>("*"),
        )) {
          const s = getComputedStyle(el);
          const r = el.getBoundingClientRect();
          if (r.width <= 1 || r.height <= 1 || s.display === "none") continue; // not shown, or visually hidden
          if (el.closest("pre")) continue; // a snippet scrolls inside its <pre>
          const hides = (v: string) => v === "hidden" || v === "clip";
          const cutX =
            hides(s.overflowX) && el.scrollWidth > el.clientWidth + 1;
          const cutY =
            hides(s.overflowY) && el.scrollHeight > el.clientHeight + 1;
          const ellipsis =
            s.textOverflow === "ellipsis" &&
            el.scrollWidth > el.clientWidth + 1;
          if (cutX || cutY || ellipsis)
            out.push(`${el.tagName.toLowerCase()}.${el.className}`);
        }
        return out;
      });
      expect(clipped).toEqual([]);

      // Every shown element that holds text of its own, measured once; no
      // two of them (neither inside the other) may cover the same area.
      const overlaps = await page.evaluate(() => {
        const boxes: { el: HTMLElement; r: DOMRect }[] = [];
        for (const el of Array.from(
          document.body.querySelectorAll<HTMLElement>("*"),
        )) {
          const ownText = Array.from(el.childNodes).some(
            (n) => n.nodeType === Node.TEXT_NODE && n.textContent?.trim(),
          );
          if (!ownText) continue;
          const r = el.getBoundingClientRect();
          if (r.width > 1 && r.height > 1) boxes.push({ el, r });
        }
        const out: string[] = [];
        for (let i = 0; i < boxes.length; i++) {
          for (let j = i + 1; j < boxes.length; j++) {
            const a = boxes[i];
            const b = boxes[j];
            if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
            const w =
              Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
            const h =
              Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
            if (w > 1 && h > 1)
              out.push(
                `${a.el.tagName.toLowerCase()} "${a.el.textContent?.trim().slice(0, 40)}" / ${b.el.tagName.toLowerCase()} "${b.el.textContent?.trim().slice(0, 40)}"`,
              );
          }
        }
        return out;
      });
      expect(overlaps).toEqual([]);
    });
  }
});

test.describe("P6 print", () => {
  for (const name of PAGES) {
    test(`${name}: details open, no background`, async ({ page }) => {
      await page.emulateMedia({ media: "print" });
      await open(page, name);
      const hidden = await page.evaluate(() => {
        const out: string[] = [];
        for (const d of Array.from(document.querySelectorAll("details"))) {
          for (const child of Array.from(d.children)) {
            // An element with no text has nothing to print.
            if (child.tagName === "SUMMARY" || !child.textContent?.trim())
              continue;
            const r = child.getBoundingClientRect();
            if (r.width === 0 || r.height === 0)
              out.push(d.querySelector("summary")?.textContent ?? "details");
          }
        }
        return out;
      });
      expect(hidden, "details whose content is hidden in print").toEqual([]);

      const coloured = await page.evaluate(() => {
        const ok = new Set([
          "rgba(0, 0, 0, 0)",
          "transparent",
          "rgb(255, 255, 255)",
        ]);
        const els = [
          document.documentElement,
          document.body,
          ...Array.from(document.body.querySelectorAll("*")).filter(
            (el) => el.getBoundingClientRect().width > 0,
          ),
        ];
        const out: string[] = [];
        for (const el of els) {
          const s = getComputedStyle(el);
          if (!ok.has(s.backgroundColor) || s.backgroundImage !== "none")
            out.push(
              `${el.tagName.toLowerCase()}.${el.className}: ${s.backgroundColor}`,
            );
        }
        return out;
      });
      expect(coloured).toEqual([]);
    });
  }
});
