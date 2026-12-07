import { existsSync } from "node:fs";
import { defineConfig, devices, type Project } from "@playwright/test";

const devPort = parseInt(process.env.VITE_DEV_PORT ?? "23000", 10);

// Feature 0110 (D21): Google Chrome runs as its own project when it is
// installed at its standard place; the bundled chromium, firefox and webkit
// always run. Detected, not configured, so no switch is needed.
const CHROME_PATHS = [
  "/opt/google/chrome/chrome",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
];
const chromeProjects: Project[] = CHROME_PATHS.some((p) => existsSync(p))
  ? [{ name: "chrome", use: { ...devices["Desktop Chrome"], channel: "chrome" } }]
  : [];

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: "html",
  use: {
    baseURL:
      process.env.PLAYWRIGHT_BASE_URL ?? `http://localhost:${devPort}`,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
    {
      name: "firefox",
      use: { ...devices["Desktop Firefox"] },
    },
    {
      name: "webkit",
      use: { ...devices["Desktop Safari"] },
    },
    ...chromeProjects,
  ],
  webServer: process.env.CI
    ? undefined
    : {
        command: "npm run dev",
        port: devPort,
        reuseExistingServer: true,
      },
});
