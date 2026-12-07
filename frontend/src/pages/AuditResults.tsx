import { useCallback, useEffect, useMemo, useReducer, useState } from "react";
import { useParams } from "react-router";
import { useTranslation } from "react-i18next";
import { useAudit } from "@/hooks/useAudit.ts";
import { useAgentStream } from "@/hooks/useAgentStream.ts";
import { useAuditComparison } from "@/hooks/useAuditComparison.ts";
import { useAuditHistory } from "@/hooks/useAuditHistory.ts";
import { AgentStream } from "@/components/results/AgentStream.tsx";
import { AuditTimeline } from "@/components/results/AuditTimeline.tsx";
import { FindingsTable } from "@/components/results/FindingsTable.tsx";
import { ScoreCard } from "@/components/results/ScoreCard.tsx";
import { SeveritySummary } from "@/components/results/SeveritySummary.tsx";
import { TokenSavings } from "@/components/results/TokenSavings.tsx";
import { OwaspCoverage } from "@/components/results/OwaspCoverage.tsx";
import { PqcReadinessCard } from "@/components/shared/PqcReadinessCard.tsx";
import { DocumentDownloadButtons } from "@/components/shared/DocumentDownloadButtons.tsx";
import { DownloadButton } from "@/components/shared/DownloadButton.tsx";
import { GitContextHeader } from "@/components/results/GitContextHeader.tsx";
import { ScanHistoryRail } from "@/components/results/ScanHistoryRail.tsx";
import { CarriedForwardBanner } from "@/components/results/CarriedForwardBanner.tsx";
import { ProveSummaryCard } from "@/components/results/ProveSummaryCard.tsx";
import { CrossAgentSummary } from "@/components/results/CrossAgentSummary.tsx";
import { AuditComparisonView } from "@/components/results/AuditComparisonView.tsx";
import { FixedFindingsList } from "@/components/results/FixedFindingsList.tsx";
import { LLMDegradedBanner } from "@/components/results/LLMDegradedBanner.tsx";
import { OpengrepTierNotice } from "@/components/results/OpengrepTierNotice.tsx";
import { agentLabel } from "@/lib/constants.ts";
import { useCopyFeedback } from "@/hooks/useCopyFeedback.ts";

function AuditIdCopy({ id }: { id: string }) {
  const { copied, onCopy } = useCopyFeedback();
  return (
    <button
      type="button"
      onClick={() => void onCopy(id)}
      title={copied ? "Copied full ID" : id}
      className="ml-2 text-[11px] font-mono text-muted-light hover:text-accent cursor-pointer"
    >
      {copied ? `${id.slice(0, 11)} ✓` : id.slice(0, 11)}
    </button>
  );
}
import { api } from "@/lib/api.ts";
import { auditReportToMarkdown } from "@/lib/markdown.ts";
import { downloadBlob } from "@/lib/download.ts";
import { CBOM, scoreNotApplicable } from "@/lib/cbom.ts";
import { applyComplianceMapping, owaspCategoryOptions } from "@/lib/compliance.ts";
import { ProveResults } from "@/components/results/ProveResults.tsx";
import type { AuditStatus, AgentStep, Finding, Source, StreamLine } from "@/lib/types.ts";

const STATUS_STYLES: Record<AuditStatus, string> = {
  pending: "bg-[#FEF3C7] text-[#92400E] border-[#FDE68A]",
  running: "bg-[#DBEAFE] text-[#1E40AF] border-[#BFDBFE]",
  completed: "bg-[#DCFCE7] text-[#166534] border-[#BBF7D0]",
  failed: "bg-[#FEE2E2] text-[#991B1B] border-[#FECACA]",
};

/**
 * The results page, remounted per audit id. The route stays mounted while
 * the history rail moves between scans, and everything the page holds — the
 * OWASP category filter, the live-stream latch, the stream's own state — is
 * about ONE audit; carried into the next it filters or labels rows it was
 * never about.
 */
const NO_FINDINGS: Finding[] = [];

export function AuditResults() {
  const { id } = useParams<{ id: string }>();
  return <AuditResultsView key={id} id={id} />;
}

function AuditResultsView({ id }: { id: string | undefined }) {
  const { t } = useTranslation();
  const { audit, fetchAudit } = useAudit(id);

  const status = audit?.status ?? "pending";
  const isTerminal = status === "completed" || status === "failed";

  // One-way latch: once we've received any live stream data, flip true and
  // never go back. useReducer with an idempotent reducer is the React-19
  // canonical way to do a one-way latch without tripping
  // react-hooks/set-state-in-effect (the rule fires on setState in effects,
  // not on dispatch). The reducer ignoring its argument means repeated
  // dispatches collapse to one state transition.
  const [hadLiveStream, markLiveStream] = useReducer(() => true, false);

  // Disable SSE when audit already terminal and we never had a live stream
  const { lines: streamLines, steps: streamSteps, connected, done: streamDone, tokenSavings, dedupStats, validationUpdates, owaspCoverage, owaspMapping, pqcReadiness, liveFindings = NO_FINDINGS } = useAgentStream(id, isTerminal && !hadLiveStream);

  // Feature 0063: while the run is live, show the streamed manifest. Feature
  // 0096: once the audit is terminal, only the persisted one. The backend
  // recounts it from the labels the stored findings carry (and clears it when
  // it rejected the mapping), so the streamed counts, taken before that, can
  // name categories no stored row backs.
  const coverage = isTerminal
    ? (audit?.owasp_coverage ?? null)
    : (owaspCoverage ?? audit?.owasp_coverage ?? null);

  // Feature 0110: the CBOM agent's readiness, by the same rule — the stream's
  // while the run is live, the stored block once it is terminal.
  const readiness = isTerminal
    ? (audit?.pqc_readiness ?? null)
    : (pqcReadiness ?? audit?.pqc_readiness ?? null);

  // 0096 follow-up: the backend leaves findings triaged false positive out of
  // the coverage it serves, computed when the audit is READ. A status saved in
  // the findings table therefore reaches the card only through a re-read.
  // Offered only when there is a card to update.
  const refreshAudit = useCallback(() => {
    if (id) void fetchAudit(id);
  }, [id, fetchAudit]);
  const onLineageSaved = coverage ? refreshAudit : undefined;

  useEffect(() => {
    if (streamLines.length > 0 && !hadLiveStream) {
      markLiveStream();
    }
  }, [streamLines.length, hadLiveStream]);

  const auditTypes = audit?.types;
  const auditCompletedAt = audit?.completed_at;
  const auditCreatedAt = audit?.created_at;
  const completedSteps: AgentStep[] = useMemo(() => {
    if (!isTerminal || !auditTypes || hadLiveStream) return [];
    return auditTypes.map((agentType) => ({
      agent_id: agentType,
      label: agentType,
      status: status === "completed" ? "complete" as const : "failed" as const,
      timestamp: auditCompletedAt ?? auditCreatedAt ?? "",
    }));
  }, [isTerminal, auditTypes, auditCompletedAt, auditCreatedAt, status, hadLiveStream]);

  const completedLines: StreamLine[] = useMemo(() => {
    if (!isTerminal || !audit || hadLiveStream) return [];
    const ts = audit.completed_at ? new Date(audit.completed_at) : new Date(audit.created_at);
    const result: StreamLine[] = [];
    let counter = 0;
    for (const agentType of audit.types ?? []) {
      result.push({ id: `c-${++counter}`, text: t("results.agentStarted", { agent: agentType }), type: "step", timestamp: ts });
      result.push({ id: `c-${++counter}`, text: t("results.agentFinished", { agent: agentType }), type: "step", timestamp: ts });
    }
    const findingCount = audit.findings?.length ?? 0;
    if (findingCount > 0) {
      result.push({ id: `c-${++counter}`, text: t("results.findingsCount", { count: findingCount }), type: "finding", timestamp: ts });
    }
    const label = status === "completed" ? t("results.auditCompleted") : t("common.failed");
    // Final id: `counter + 1` (not `++counter`) — nothing reads counter after
    // this, so the write-back is dead (eslint no-useless-assignment).
    result.push({ id: `c-${counter + 1}`, text: label, type: "step", timestamp: ts });
    return result;
  }, [isTerminal, audit, status, t, hadLiveStream]);

  const useSynthetic = isTerminal && !hadLiveStream;
  const lines = useSynthetic ? completedLines : streamLines;
  const steps = useSynthetic ? completedSteps : streamSteps;
  const done = isTerminal ? true : streamDone;

  // Feature 0058 (R9): graceful-absence notice when the opengrep tier was
  // ticked but unavailable. Hoisted once — both the terminal and running
  // layouts render this same element (simplify review #3).
  const opengrepNotice = <OpengrepTierNotice lines={lines} />;

  // Feature 0046 issue #19: merge live L5 verdict updates into the
  // findings array so cards / table show the in-progress badge update
  // before the audit's final result event arrives.
  // Feature 0096 (R15): while the run is live the audit record holds no rows
  // (the backend stores them, labelled, in the step that completes it), so
  // the page shows the rows the stream delivered. At terminal status the
  // persisted rows replace them.
  const rowsSource = !isTerminal && liveFindings.length > 0 ? liveFindings : audit?.findings;
  const validatedFindings = useMemo(() => {
    const base = rowsSource ?? NO_FINDINGS;
    if (!validationUpdates || Object.keys(validationUpdates).length === 0) {
      return base;
    }
    return base.map((f) => {
      const upd = f.id ? validationUpdates[f.id] : undefined;
      if (!upd) return f;
      return {
        ...f,
        validation_status: upd.status ?? f.validation_status,
        validation_confidence: upd.confidence ?? f.validation_confidence,
      };
    });
  }, [rowsSource, validationUpdates]);

  // Feature 0096 (R15): while the audit is not terminal, label the live rows
  // with the OWASP agent's streamed mapping — the same pure rule the backend
  // applies before it persists — so chips appear before persistence. Once the
  // audit is terminal the persisted labels are the truth.
  const findings = useMemo(
    () => (!isTerminal && owaspMapping ? applyComplianceMapping(validatedFindings, owaspMapping) : validatedFindings),
    [isTerminal, owaspMapping, validatedFindings],
  );

  // Feature 0096: the findings table's OWASP category filter, owned here so
  // the coverage card's categories can set it too.
  const [owaspCategory, setOwaspCategory] = useState("all");
  const labelledCategories = useMemo(
    () => new Set(owaspCategoryOptions(findings).map((o) => o.id)),
    [findings],
  );
  const selectCoverageCategory = (category: string) => {
    setOwaspCategory(category);
    document.querySelector("[data-testid='findings-table']")?.scrollIntoView?.({ block: "start", behavior: "smooth" });
  };
  const coverageCard = coverage && (
    <OwaspCoverage
      manifest={coverage}
      selectableIds={labelledCategories}
      selectedCategory={owaspCategory}
      onSelectCategory={selectCoverageCategory}
    />
  );
  const proveResults = audit?.prove_results ?? [];
  const scores = audit?.scores ?? {};
  // While the run is live `scores.cbom` is not there yet; the card then shows no score.
  const readinessCard = readiness && <PqcReadinessCard readiness={readiness} score={scores[CBOM]} />;
  const hasScores = Object.keys(scores).length > 0;

  // For prove-only audits, original findings live in config.prove.findings
  const proveFindings = useMemo(() => {
    if (findings.length > 0) return findings;
    const cfg = audit?.config as Record<string, Record<string, unknown>> | undefined;
    const pf = cfg?.prove?.findings;
    if (Array.isArray(pf)) return pf as Finding[];
    return [];
  }, [findings, audit?.config]);

  // Source data for git context
  const [source, setSource] = useState<Source | null>(null);
  useEffect(() => {
    if (!audit?.source_id) return;
    api.getSource(audit.source_id).then(setSource).catch(() => {});
  }, [audit?.source_id]);

  // Comparison & history hooks
  const comparison = useAuditComparison(id, isTerminal);
  // Feature 0091: the history of this scan's TARGET, not of its source path —
  // a scan of the same codebase under a different mount belongs on the same
  // rail.
  const { scans: targetScans } = useAuditHistory(audit?.target_key);

  // For completed audits, agent output is collapsed by default
  const [showStream, setShowStream] = useState(false);

  // --- COMPLETED / FAILED layout: findings-first ---
  if (isTerminal) {
    return (
      <div className="space-y-5 max-w-6xl">
        {/* Feature 0039: LLM-degraded banner — shows the canonical message
            captured at audit-creation time when LLM was unreachable. */}
        <LLMDegradedBanner preset={audit?.degraded_reason} />

        {opengrepNotice}

        {/* Status bar */}
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            <span className={`badge border ${STATUS_STYLES[status]}`}>
              {t(`common.${status}`)}
            </span>
            <span className="text-[11px] text-muted-light font-mono" title={id}>{id?.slice(0, 11)}</span>
            {findings.length > 0 && audit && (
              <DownloadButton
                label={t("results.exportReport")}
                onClick={() => {
                  const md = auditReportToMarkdown(audit, findings, audit.source_path);
                  downloadBlob(
                    new Blob([md], { type: "text/markdown" }),
                    `vulture-audit-${(id ?? "report").slice(0, 8)}.md`,
                  );
                }}
              />
            )}
            {/* Feature 0110: the CBOM documents, whether or not there are findings */}
            {audit && id && <DocumentDownloadButtons auditId={id} types={audit.types ?? []} />}
          </div>
          {audit?.source_path && (
            <div className="flex items-center gap-2 text-[12px] text-muted">
              <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
              </svg>
              <span className="font-medium truncate max-w-xs" title={audit.source_path}>
                {audit.source_path}
              </span>
              {id && <AuditIdCopy id={id} />}
            </div>
          )}
        </div>

        {/* Git context + comparison delta */}
        <GitContextHeader source={source} comparison={comparison} previousAuditId={comparison?.previous_audit_id} />

        {/* Every scan of this codebase, newest first, this one marked, with
            the way out to everything ever reported for the codebase. This
            REPLACES the old finding-count sparkline: now that history is keyed
            by codebase rather than by path, consecutive entries can be scans
            of different sub-paths, and a trend line drawn between them painted
            a rise or fall that never happened. */}
        <ScanHistoryRail
          scans={targetScans}
          currentAuditId={id}
          targetKey={audit?.target_key}
        />

        {/* How much of this scan was already known before it ran */}
        <CarriedForwardBanner comparison={comparison} />

        {/* Summary row: scores + severity side-by-side */}
        {(hasScores || findings.length > 0) && (
          <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto] gap-5 items-start">
            {/* Severity breakdown */}
            {findings.length > 0 && (
              <SeveritySummary findings={findings} />
            )}

            {/* Score cards - horizontal */}
            {hasScores && (
              <div className="flex gap-3">
                {Object.entries(scores).map(([agent, score]) => (
                  <ScoreCard
                    key={agent}
                    label={agentLabel(agent, t)}
                    score={score}
                    notApplicable={scoreNotApplicable(agent, readiness)}
                    reason={t("results.pqc.empty")}
                  />
                ))}
              </div>
            )}
          </div>
        )}

        {/* Token savings from memory optimization */}
        {(tokenSavings || dedupStats) && <TokenSavings savings={tokenSavings} dedupStats={dedupStats} />}

        {/* OWASP Top 10 coverage (feature 0063); categories filter (0096) */}
        {coverageCard}

        {/* Post-quantum readiness (feature 0110) */}
        {readinessCard}

        {/* Agent timeline - compact horizontal for completed */}
        {steps.length > 0 && (
          <div className="card px-4 py-3">
            <div className="flex items-center gap-6">
              <span className="text-[11px] font-semibold text-muted uppercase tracking-wider shrink-0">{t("results.timeline")}</span>
              {steps.map((step) => {
                const isComplete = step.status === "complete";
                const isFailed = step.status === "failed";
                return (
                  <div key={step.agent_id} className="flex items-center gap-2">
                    {isComplete && (
                      <svg className="w-3.5 h-3.5 text-success" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2.5}>
                        <path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" />
                      </svg>
                    )}
                    {isFailed && (
                      <svg className="w-3.5 h-3.5 text-danger" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2.5}>
                        <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                      </svg>
                    )}
                    {!isComplete && !isFailed && (
                      <div className="w-2.5 h-2.5 rounded-full bg-border" />
                    )}
                    <span className="text-[12px] font-medium text-foreground">{agentLabel(step.agent_id, t)}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Prove summary card */}
        {proveResults.length > 0 && (
          <ProveSummaryCard results={proveResults} totalFindings={findings.length} />
        )}

        {/* Cross-agent summary */}
        <CrossAgentSummary findings={findings} />

        {/* Comparison view (collapsible) */}
        {comparison && comparison.has_previous && (
          <AuditComparisonView comparison={comparison} />
        )}

        {/* Fixed findings list (collapsible) */}
        {comparison && comparison.fixed_findings && comparison.fixed_findings.length > 0 && (
          <FixedFindingsList findings={comparison.fixed_findings} />
        )}

        {/* No findings state */}
        {findings.length === 0 && proveResults.length === 0 && (
          <div className="card p-8 text-center">
            <svg className="w-10 h-10 text-success mx-auto mb-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
            </svg>
            <p className="text-[13px] text-muted">{t("results.noFindings")}</p>
          </div>
        )}

        {/* Findings table - full width */}
        {findings.length > 0 && (
          <FindingsTable
            findings={findings}
            auditId={id}
            proveResults={proveResults}
            owaspCategory={owaspCategory}
            onOwaspCategoryChange={setOwaspCategory}
            onLineageSaved={onLineageSaved}
            originsRecorded={audit?.origins_recorded}
          />
        )}

        {/* Prove verification results */}
        {proveResults.length > 0 && (
          <ProveResults results={proveResults} findings={proveFindings} auditId={id} />
        )}

        {/* Agent output - collapsible, collapsed by default */}
        <div>
          <button
            type="button"
            className="flex items-center gap-2 text-[12px] text-muted hover:text-foreground transition-colors cursor-pointer mb-2"
            onClick={() => setShowStream((v) => !v)}
          >
            <svg
              className={`w-3.5 h-3.5 transition-transform ${showStream ? "rotate-90" : ""}`}
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              strokeWidth={2}
            >
              <path strokeLinecap="round" strokeLinejoin="round" d="M9 5l7 7-7 7" />
            </svg>
            {showStream ? t("results.hideOutput") : t("results.showOutput")}
          </button>
          {showStream && (
            <AgentStream lines={lines} connected={true} done={true} />
          )}
        </div>
      </div>
    );
  }

  // --- RUNNING / PENDING layout: stream-first ---
  return (
    <div className="space-y-5 max-w-6xl">
      {opengrepNotice}

      {/* Status bar */}
      <div className="flex items-center gap-4">
        <span className={`badge border ${STATUS_STYLES[status]}`}>
          {t(`common.${status}`)}
        </span>
        <span className="text-[11px] text-muted-light font-mono">{id}</span>
      </div>

      <ScanHistoryRail scans={targetScans} currentAuditId={id} targetKey={audit?.target_key} />

      {/* Main grid: stream + timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2">
          <AgentStream lines={lines} connected={connected} done={done} />
        </div>

        <div className="space-y-5">
          <AuditTimeline steps={steps} />

          {hasScores && (
            <div>
              <h3 className="label mb-3">{t("results.scores")}</h3>
              <div className="grid grid-cols-1 gap-3">
                {Object.entries(scores).map(([agent, score]) => (
                  <ScoreCard
                    key={agent}
                    label={agentLabel(agent, t)}
                    score={score}
                    notApplicable={scoreNotApplicable(agent, readiness)}
                    reason={t("results.pqc.empty")}
                  />
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Token savings */}
      {(tokenSavings || dedupStats) && <TokenSavings savings={tokenSavings} dedupStats={dedupStats} />}

      {/* OWASP Top 10 coverage (feature 0063); categories filter (0096) */}
      {coverageCard}

      {/* Post-quantum readiness (feature 0110) */}
      {readinessCard}

      {/* Findings as they arrive */}
      {findings.length > 0 && (
        <>
          <SeveritySummary findings={findings} />
          <FindingsTable
            findings={findings}
            auditId={id}
            owaspCategory={owaspCategory}
            onOwaspCategoryChange={setOwaspCategory}
          />
        </>
      )}
    </div>
  );
}
