import { defineConfig, mergeConfig } from "vitest/config";
import viteConfig from "./vite.config";

// Feature 0110 (D21): coverage is measured, not claimed. The files the CBOM UI
// added are held to 100%; `npm run test:coverage` fails below it.
const COVERAGE_0110 = [
  "src/components/shared/CoverageCard.tsx",
  "src/components/shared/PqcReadinessCard.tsx",
  "src/components/shared/DocumentDownloadButtons.tsx",
  "src/components/shared/DownloadButton.tsx",
  "src/hooks/useCbomDownload.ts",
  "src/lib/cbom.ts",
  "src/lib/download.ts",
];

export default mergeConfig(
  viteConfig,
  defineConfig({
    test: {
      globals: true,
      environment: "jsdom",
      setupFiles: ["./src/test/setup.ts"],
      include: ["src/**/*.test.{ts,tsx}"],
      css: true,
      coverage: {
        provider: "v8",
        include: COVERAGE_0110,
        thresholds: { lines: 100, functions: 100, branches: 100, statements: 100 },
      },
    },
  }),
);
