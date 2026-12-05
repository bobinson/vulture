import type { ReactNode } from "react";

interface CoverageCardProps {
  /** data-testid of the card root. */
  testId: string;
  title: ReactNode;
  /** A small tag after the title (an edition, a scope). */
  pill?: ReactNode;
  /** A short figure after the pill (a count, a score). */
  summary?: ReactNode;
  /** A warning shown with role="alert", only when given. */
  alert?: ReactNode;
  /** The header icon; a check in a circle when not given. */
  icon?: ReactNode;
  /** The card's body (rows). */
  children?: ReactNode;
}

const CHECK_ICON = (
  <svg className="w-4 h-4 text-accent shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden>
    <path strokeLinecap="round" strokeLinejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
  </svg>
);

/** A header part, left out when it is not given. */
function Part({ value, className, role }: { value: ReactNode; className: string; role?: string }) {
  if (value == null) return null;
  return <span role={role} className={className}>{value}</span>;
}

/**
 * Feature 0110 (D24): the coverage card look, taken out of OwaspCoverage so
 * other coverage-style cards (PQC readiness) share it. The header is the
 * title, then the pill, the summary and the alert; the body is the children.
 */
export function CoverageCard({ testId, title, pill, summary, alert, icon = CHECK_ICON, children }: CoverageCardProps) {
  return (
    <div data-testid={testId} className="card px-4 py-3 text-[12px] border-l-2 border-accent">
      <div className="flex items-center gap-2 flex-wrap mb-2">
        {icon}
        <span className="font-semibold text-foreground">{title}</span>
        <Part value={pill} className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-cream text-muted border border-border" />
        <Part value={summary} className="text-muted-light" />
        <Part value={alert} role="alert" className="text-[11px] font-medium px-2 py-0.5 rounded bg-[#FEF3C7] text-[#92400E]" />
      </div>
      {children}
    </div>
  );
}
