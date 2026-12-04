export const ROUTES = {
  DASHBOARD: "/",
  AUDIT: "/audit",
  AUDIT_RESULTS: (id: string) => `/audit/${id}`,
  TARGETS: "/targets",
  TARGET_REPORT: (key: string) => `/targets/${encodeURIComponent(key)}`,
  LINEAGE: (id: string) => `/lineage/${id}`,
  MEMORIES: "/memories",
  SETTINGS: "/settings",
} as const;

export const SEVERITY_COLORS: Record<string, string> = {
  critical: "severity-critical",
  high: "severity-high",
  medium: "severity-medium",
  low: "severity-low",
  info: "severity-info",
};

export const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

/** CSRF header of the cookie session (feature 0102). The SPA sends it on every
 *  API request: with it a sign-in sets the HttpOnly session cookie, and the
 *  backend refuses a cookie-authenticated write or a logout without it. A
 *  cross-site page cannot add it: the backend's CORS preflight never allows it. */
export const CSRF_HEADER = "X-Vulture-CSRF";


export const AGENT_TYPES = [
  "chaos",
  "owasp",
  "soc2",
  "cwe",
  "xss",
  "ssdf",
  "do178c",
  "asvs",
  "cbom",
] as const;

/** Agents that run only when selected by name and whose score is left out of
 *  the audit's average (feature 0110: the PQC score never lowers it). Must equal
 *  the Go registry's `ExplicitOnly` set; agent_lists_test.go checks that. */
export const EXPLICIT_ONLY_AGENT_TYPES = ["cbom"] as const;

/** Resolve agent type to i18n display name with fallback.
 *  Acronym-like types (all-alpha, ≤6 chars) are uppercased: "ssdf" → "SSDF".
 *  Longer names get first-letter capitalization: "discover" → "Discover".
 */
export function agentLabel(type: string, t: (key: string) => string): string {
  const key = `agents.${type}`;
  const label = t(key);
  if (label !== key) return label;
  if (type.length <= 6) return type.toUpperCase();
  return type.charAt(0).toUpperCase() + type.slice(1);
}

