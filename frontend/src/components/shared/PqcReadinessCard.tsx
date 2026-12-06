import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { CoverageCard } from "@/components/shared/CoverageCard.tsx";
import type { PqcReadiness } from "@/lib/types.ts";

interface PqcReadinessCardProps {
  readiness: PqcReadiness;
  /** `scores.cbom`. The block carries no score of its own (design §5.10). */
  score?: number;
}

// The dot colour of each policy class: ready classes green, CNSA 1.0 interim
// amber, not approved and broken red, the rest grey.
const CLASS_TONES = new Map<string, string>([
  ["cnsa2", "bg-success"],
  ["hybrid_approved", "bg-success"],
  ["cnsa2_restricted", "bg-success-light"],
  ["cnsa1_interim", "bg-warning"],
  ["not_approved", "bg-danger-light"],
  ["broken", "bg-danger"],
  ["unknown", "bg-muted-light"],
]);

function classTone(id: string): string {
  return CLASS_TONES.get(id) ?? "bg-border";
}

function sum(counts: Record<string, number>): number {
  return Object.values(counts).reduce((a, b) => a + b, 0);
}

const LOCK_ICON = (
  <svg className="w-4 h-4 text-accent shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden>
    <path strokeLinecap="round" strokeLinejoin="round" d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z" />
  </svg>
);

function StatusWord({ status }: { status: PqcReadiness["status"] }) {
  const { t } = useTranslation();
  return <span data-testid="pqc-readiness-status">{t(`results.pqc.status.${status}`)}</span>;
}

/** The score, shown only when something was in scope: otherwise the empty line says why. */
function Summary({ readiness, score }: PqcReadinessCardProps) {
  const showScore = score !== undefined && readiness.in_scope_total > 0;
  return (
    <span className="inline-flex items-baseline gap-2">
      {showScore && (
        <span>
          <span data-testid="pqc-readiness-score" className="font-mono font-semibold text-foreground">{score}</span>/100
        </span>
      )}
      {readiness.status === "complete" && <StatusWord status="complete" />}
    </span>
  );
}

/** "Ready 3 / 5", or the empty line when nothing was in scope. A failed run shows neither. */
function ReadyLine({ readiness: r }: { readiness: PqcReadiness }) {
  const { t } = useTranslation();
  if (r.status === "failed") return null;
  if (r.in_scope_total === 0) {
    return <p data-testid="pqc-readiness-empty" className="text-muted">{t("results.pqc.empty")}</p>;
  }
  return (
    <p data-testid="pqc-readiness-ready" className="text-muted">
      {t("results.pqc.ready")}{" "}
      <span className="font-mono text-foreground">{r.ready} / {r.in_scope_total}</span>
    </p>
  );
}

/** Harvest now, decrypt later: in-scope key exchange a quantum computer could break. */
function HndlLine({ count }: { count?: number }) {
  const { t } = useTranslation();
  if (count === undefined) return null;
  return (
    <p data-testid="pqc-readiness-hndl" className="text-muted">
      {t("results.pqc.hndl")}{" "}
      <span data-testid="pqc-readiness-hndl-count" className={`font-mono ${count > 0 ? "text-danger" : "text-foreground"}`}>{count}</span>
    </p>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="text-[11px] font-semibold text-muted uppercase tracking-wider mb-1">{title}</p>
      <ul className="space-y-1">{children}</ul>
    </div>
  );
}

function ClassRow({ id, count }: { id: string; count: number }) {
  const { t } = useTranslation();
  return (
    <li data-testid={`pqc-readiness-class-${id}`} className="flex items-center gap-2 min-w-0">
      <span aria-hidden className={`w-1.5 h-1.5 rounded-full shrink-0 ${classTone(id)}`} />
      <span className={`truncate ${count > 0 ? "text-foreground" : "text-muted-light"}`}>{t(`results.pqc.class.${id}`)}</span>
      <span data-testid={`pqc-readiness-class-${id}-count`} className="ml-auto font-mono text-muted">{count}</span>
    </li>
  );
}

/** One function: its total and a thin bar split by class. */
function FunctionRow({ id, counts }: { id: string; counts: Record<string, number> }) {
  const { t } = useTranslation();
  const total = sum(counts);
  const parts = Object.entries(counts).filter(([, n]) => n > 0);
  return (
    <li data-testid={`pqc-readiness-function-${id}`} className="min-w-0">
      <div className="flex items-center gap-2">
        <span className="truncate text-foreground">{t(`results.pqc.function.${id}`)}</span>
        <span data-testid={`pqc-readiness-function-${id}-total`} className="ml-auto font-mono text-muted">{total}</span>
      </div>
      <div aria-hidden className="flex h-1 mt-0.5 rounded-full overflow-hidden bg-cream-dark">
        {parts.map(([cls, n]) => (
          <span key={cls} className={classTone(cls)} style={{ width: `${(100 * n) / total}%` }} />
        ))}
      </div>
    </li>
  );
}

interface BreakdownProps {
  counts?: PqcReadiness["counts"];
  byFunction?: PqcReadiness["by_function"];
}

function ClassList({ counts = {} }: { counts?: PqcReadiness["counts"] }) {
  const { t } = useTranslation();
  return (
    <Section title={t("results.pqc.classes")}>
      {Object.entries(counts).map(([id, n]) => (
        <ClassRow key={id} id={id} count={n} />
      ))}
    </Section>
  );
}

function FunctionList({ byFunction = {} }: { byFunction?: PqcReadiness["by_function"] }) {
  const { t } = useTranslation();
  return (
    <Section title={t("results.pqc.byFunction")}>
      {Object.entries(byFunction).map(([id, c]) => (
        <FunctionRow key={id} id={id} counts={c} />
      ))}
    </Section>
  );
}

/** Items per class and per use. A run whose policy did not load has neither. */
function Breakdown({ counts, byFunction }: BreakdownProps) {
  if (!counts && !byFunction) return null;
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3">
      <ClassList counts={counts} />
      <FunctionList byFunction={byFunction} />
    </div>
  );
}

/**
 * Feature 0110 (D24, design §5.16): the CBOM agent's post-quantum readiness,
 * on the coverage card. A partial or failed inventory is flagged with an
 * alert, so its score of 0 never reads as a measured one. The class counts
 * and the per-use rows cover every item found, in scope or not.
 */
export function PqcReadinessCard({ readiness, score }: PqcReadinessCardProps) {
  const { t } = useTranslation();
  const complete = readiness.status === "complete";
  return (
    <CoverageCard
      testId="pqc-readiness"
      title={t("results.pqc.title")}
      icon={LOCK_ICON}
      pill={<span data-testid="pqc-readiness-scope">{t(`results.pqc.scope.${readiness.scope}`)}</span>}
      summary={<Summary readiness={readiness} score={score} />}
      alert={complete ? undefined : <StatusWord status={readiness.status} />}
    >
      <div className="space-y-1 mb-3">
        <ReadyLine readiness={readiness} />
        <HndlLine count={readiness.shor_vulnerable_key_establishment} />
      </div>
      <Breakdown counts={readiness.counts} byFunction={readiness.by_function} />
    </CoverageCard>
  );
}
