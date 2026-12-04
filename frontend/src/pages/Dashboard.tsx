import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { useTranslation } from "react-i18next";
import { ROUTES, AGENT_TYPES, EXPLICIT_ONLY_AGENT_TYPES, agentLabel } from "@/lib/constants.ts";
import { api } from "@/lib/api.ts";
import { useCopyFeedback } from "@/hooks/useCopyFeedback.ts";
import { useTargets } from "@/hooks/useTargets.ts";
import { TargetsList } from "@/components/targets/TargetsList.tsx";
import type { Audit, AuditStatus, DashboardStats } from "@/lib/types.ts";

function AuditIdCopy({ id, className }: { id: string; className?: string }) {
  const { copied, onCopy } = useCopyFeedback();
  return (
    <button
      type="button"
      onClick={(e) => { e.stopPropagation(); e.preventDefault(); void onCopy(id); }}
      title={copied ? "Copied full ID" : id}
      className={className ?? "text-[11px] text-muted-light font-mono truncate hover:text-accent cursor-pointer"}
    >
      {copied ? `${id.slice(0, 11)} ✓` : id.slice(0, 11)}
    </button>
  );
}

const STATUS_DOTS: Record<string, string> = {
  completed: "bg-success",
  running: "bg-accent",
  pending: "bg-muted-light",
  failed: "bg-danger",
};

const STATUS_FILTERS: AuditStatus[] = ["completed", "running", "pending", "failed"];
// Feature 0110: an explicit-only agent's score (the PQC readiness of cbom) is
// an inventory measure, not compliance, so it never moves the average. A
// constant, not /api/agents: a read-only viewer gets [] from that.
const AVERAGE_EXCLUDED: ReadonlySet<string> = new Set(EXPLICIT_ONLY_AGENT_TYPES);

function getScoreAvg(scores?: Record<string, number>): number | null {
  if (!scores) return null;
  const vals = Object.entries(scores)
    .filter(([agent]) => !AVERAGE_EXCLUDED.has(agent))
    .map(([, score]) => score);
  if (vals.length === 0) return null;
  return Math.round(vals.reduce((a, b) => a + b, 0) / vals.length);
}

export function Dashboard() {
  const { t } = useTranslation();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [audits, setAudits] = useState<Audit[]>([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<AuditStatus | "all">("all");
  const [typeFilter, setTypeFilter] = useState<string | "all">("all");
  const [limit, setLimit] = useState(10);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  // Feature 0091: the dashboard leads with TARGETS — the codebase, not the
  // individual run, is what a reader navigates by. Loaded independently of the
  // audit list so neither can block the other's first paint.
  const { targets, loading: targetsLoading, error: targetsError, reload: reloadTargets } = useTargets();

  useEffect(() => {
    Promise.all([
      api.getStats().then(setStats).catch(() => {}),
      api.listAudits(50).then(setAudits).catch(() => setError(true)),
    ]).finally(() => setLoading(false));
  }, []);

  const filtered = useMemo(() => {
    let result = audits;
    if (statusFilter !== "all") {
      result = result.filter((a) => a.status === statusFilter);
    }
    if (typeFilter !== "all") {
      result = result.filter((a) => a.types?.includes(typeFilter));
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      result = result.filter(
        (a) =>
          a.id.toLowerCase().includes(q) ||
          a.types?.some((t) => t.toLowerCase().includes(q)) ||
          a.source_id.toLowerCase().includes(q),
      );
    }
    return result;
  }, [audits, statusFilter, typeFilter, search]);

  const visible = filtered.slice(0, limit);
  const hasMore = filtered.length > limit;

  const handleLoadMore = useCallback(() => {
    setLimit((l) => l + 10);
  }, []);

  if (error && audits.length === 0 && !loading) {
    return (
      <div className="max-w-5xl">
        <div className="card p-8 text-center space-y-3">
          <p className="text-[13px] text-danger">{t("errors.fetchFailed")}</p>
          <button type="button" className="btn-secondary text-[13px]" onClick={() => window.location.reload()}>
            {t("common.retry")}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-5xl space-y-6">
      {/* Subtitle */}
      <p className="text-[13px] text-muted -mt-4">{t("dashboard.subtitle")}</p>

      {/* Stats row — compact, Linear-style metric cards */}
      <div className={`grid grid-cols-2 gap-3 ${(stats?.prove_total ?? 0) > 0 ? "lg:grid-cols-6" : "lg:grid-cols-4"}`}>
        {[
          { label: t("dashboard.auditsRun"), value: stats?.audits_run ?? 0 },
          { label: t("dashboard.totalFindings"), value: stats?.total_findings ?? 0 },
          { label: t("dashboard.criticalIssues"), value: stats?.critical_issues ?? 0 },
          { label: t("dashboard.avgScore"), value: stats?.average_score ? `${stats.average_score}%` : "\u2014" },
          ...((stats?.prove_total ?? 0) > 0
            ? [
                { label: t("prove.totalVerified"), value: stats?.prove_verified ?? 0 },
                { label: t("prove.verificationRate"), value: stats?.prove_total ? `${Math.round(((stats?.prove_verified ?? 0) / stats.prove_total) * 100)}%` : "\u2014" },
              ]
            : []),
        ].map((stat) => (
          <div key={stat.label} className="card px-4 py-3">
            <p className="text-[11px] text-muted font-medium uppercase tracking-wide mb-1">{stat.label}</p>
            {loading ? (
              // Same box, same height — the number arrives INTO the card
              // rather than the card arriving with it. Mirrors TileRow on the
              // target report.
              <div className="h-7 w-10 rounded bg-cream-dark animate-pulse" aria-hidden="true" />
            ) : (
              <p className="text-xl font-semibold text-foreground tabular-nums tracking-tight">{stat.value}</p>
            )}
          </div>
        ))}
      </div>

      {/* Targets — click one to open its aggregate report */}
      <div>
        <div className="flex items-center justify-between mb-2">
          <h2 className="text-[13px] font-semibold text-foreground">{t("targets.title")}</h2>
          <Link to={ROUTES.TARGETS} className="text-[11px] text-muted hover:text-accent transition-colors">
            {t("targets.allTargets")}
          </Link>
        </div>
        <TargetsList
          targets={targets}
          loading={targetsLoading}
          error={targetsError}
          onRetry={reloadTargets}
        />
      </div>

      {/* Quick action */}
      <div className="flex items-center justify-between">
        <Link to={ROUTES.AUDIT} className="btn-primary">
          {t("dashboard.newAudit")}
          <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M12 4v16m8-8H4" />
          </svg>
        </Link>
      </div>

      {/* Audit list */}
      <div>
        <div className="flex items-center justify-between mb-2">
          <h2 className="text-[13px] font-semibold text-foreground">{t("dashboard.recentAudits")}</h2>
        </div>

        {/* Search and filters */}
        {audits.length > 0 && (
          <div className="space-y-2 mb-3">
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                placeholder={t("dashboard.searchPlaceholder")}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="input-field flex-1 !py-1.5 !text-[12px]"
              />
              <div className="flex gap-1">
                <button
                  type="button"
                  className={`px-2.5 py-1 text-[11px] rounded-md transition-colors cursor-pointer font-medium ${
                    statusFilter === "all"
                      ? "bg-foreground text-surface"
                      : "text-muted hover:text-foreground hover:bg-cream-dark"
                  }`}
                  onClick={() => setStatusFilter("all")}
                >
                  {t("results.all")}
                </button>
                {STATUS_FILTERS.map((s) => (
                  <button
                    key={s}
                    type="button"
                    className={`px-2.5 py-1 text-[11px] rounded-md transition-colors cursor-pointer flex items-center gap-1.5 font-medium ${
                      statusFilter === s
                        ? "bg-foreground text-surface"
                        : "text-muted hover:text-foreground hover:bg-cream-dark"
                    }`}
                    onClick={() => setStatusFilter(s)}
                  >
                    <span className={`w-1.5 h-1.5 rounded-full ${STATUS_DOTS[s]}`} />
                    {t(`common.${s}`)}
                  </button>
                ))}
              </div>
            </div>
            {/* Audit type filter */}
            <div className="flex items-center gap-2">
              <span className="text-[11px] text-muted-light">{t("dashboard.filterByType")}:</span>
              <div className="flex gap-1">
                <button
                  type="button"
                  className={`px-2.5 py-1 text-[11px] rounded-md transition-colors cursor-pointer font-medium ${
                    typeFilter === "all"
                      ? "bg-foreground text-surface"
                      : "text-muted hover:text-foreground hover:bg-cream-dark"
                  }`}
                  onClick={() => setTypeFilter("all")}
                >
                  {t("results.all")}
                </button>
                {AGENT_TYPES.map((at) => (
                  <button
                    key={at}
                    type="button"
                    className={`px-2.5 py-1 text-[11px] rounded-md transition-colors cursor-pointer font-medium ${
                      typeFilter === at
                        ? "bg-foreground text-surface"
                        : "text-muted hover:text-foreground hover:bg-cream-dark"
                    }`}
                    onClick={() => setTypeFilter(at)}
                  >
                    {agentLabel(at, t)}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {loading ? (
          // The audit list is the ONLY thing that waits on the audit request.
          // It used to be the whole page: the target list, which loads from a
          // different endpoint and usually first, could not paint until the
          // audit list had.
          <div className="card p-8 flex items-center justify-center">
            <div className="w-5 h-5 border-2 border-accent/20 border-t-accent rounded-full animate-spin" />
          </div>
        ) : audits.length === 0 ? (
          <div className="card p-8 text-center">
            <p className="text-[13px] text-muted">{t("dashboard.noAudits")}</p>
          </div>
        ) : filtered.length === 0 ? (
          <div className="card p-6 text-center">
            <p className="text-[13px] text-muted">{t("dashboard.noMatches")}</p>
          </div>
        ) : (
          <>
            <div className="card overflow-hidden divide-y divide-border">
              {visible.map((audit) => {
                const findCount = audit.findings_count ?? audit.findings?.length ?? 0;
                const avgScore = getScoreAvg(audit.scores);
                const sourceName = audit.source_path
                  ? audit.source_path.split("/").filter(Boolean).pop() ?? audit.source_path
                  : null;
                return (
                  <Link
                    key={audit.id}
                    to={ROUTES.AUDIT_RESULTS(audit.id)}
                    className="flex items-center justify-between px-4 py-3 hover:bg-cream/60 transition-colors group"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${STATUS_DOTS[audit.status] ?? "bg-muted-light"}`} />
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <p className="text-[13px] font-medium text-foreground truncate group-hover:text-accent transition-colors">
                            {(audit.types ?? []).map((tp) => agentLabel(tp, t)).join(", ") || "Unknown"}
                          </p>
                          {findCount > 0 && (
                            <span className="text-[10px] font-medium text-muted bg-cream-dark px-1.5 py-0.5 rounded-full tabular-nums shrink-0">
                              {findCount}
                            </span>
                          )}
                          {(audit.prove_count ?? 0) > 0 && (
                            <span className="inline-flex items-center gap-0.5 text-[10px] font-medium text-[#991B1B] bg-[#FEE2E2] px-1.5 py-0.5 rounded-full tabular-nums shrink-0">
                              <svg className="w-2.5 h-2.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2.5}>
                                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" />
                              </svg>
                              {audit.prove_count}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-2 min-w-0">
                          {sourceName && (
                            <span className="text-[11px] text-accent/70 font-medium truncate" title={audit.source_path}>
                              {sourceName}
                            </span>
                          )}
                          <AuditIdCopy id={audit.id} />

                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-4 shrink-0">
                      {avgScore !== null && (
                        <span className={`text-[12px] font-semibold tabular-nums ${avgScore >= 80 ? "text-success" : avgScore >= 50 ? "text-warning" : "text-danger"}`}>
                          {avgScore}%
                        </span>
                      )}
                      <span className="text-[11px] text-muted-light tabular-nums w-20 text-right">
                        {new Date(audit.created_at).toLocaleDateString()}
                      </span>
                    </div>
                  </Link>
                );
              })}
            </div>

            {hasMore && (
              <button
                type="button"
                className="w-full mt-2 py-2 text-[12px] text-muted hover:text-foreground transition-colors cursor-pointer"
                onClick={handleLoadMore}
              >
                {t("dashboard.loadMore", { shown: visible.length, total: filtered.length })}
              </button>
            )}
          </>
        )}
      </div>
    </div>
  );
}
