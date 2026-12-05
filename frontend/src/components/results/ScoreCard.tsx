import { useTranslation } from "react-i18next";

interface ScoreCardProps {
  label: string;
  score: number;
  /** The score measures nothing (feature 0110: CBOM with nothing in scope): "n/a", no arc. */
  notApplicable?: boolean;
  /** Why it is not applicable, shown as the card's title. */
  reason?: string;
}

function getScoreColor(score: number): string {
  if (score >= 80) return "text-success";
  if (score >= 50) return "text-warning";
  return "text-danger";
}

function getStrokeColor(score: number): string {
  if (score >= 80) return "#2DA44E";
  if (score >= 50) return "#BF8700";
  return "#CF222E";
}

export function ScoreCard({ label, score, notApplicable = false, reason }: ScoreCardProps) {
  const { t } = useTranslation();
  const valueClass = notApplicable ? "text-muted" : getScoreColor(score);

  return (
    <div
      data-testid="score-card"
      title={notApplicable ? reason : undefined}
      className="card px-4 py-4 flex flex-col items-center gap-2"
    >
      <div className="relative w-20 h-20">
        <svg className="w-20 h-20 -rotate-90" viewBox="0 0 100 100">
          <circle
            cx="50" cy="50" r="40"
            fill="none"
            stroke="var(--color-border)"
            strokeWidth="6"
          />
          {!notApplicable && <ScoreArc score={score} />}
        </svg>
        <div className="absolute inset-0 flex items-center justify-center">
          <span data-testid="score-value" className={`text-lg font-semibold tabular-nums ${valueClass}`}>
            {notApplicable ? t("results.scoreNotApplicable") : Math.round(score)}
          </span>
        </div>
      </div>
      <p className="text-[11px] font-semibold text-muted tracking-wider">{label}</p>
    </div>
  );
}

function ScoreArc({ score }: { score: number }) {
  const circumference = 2 * Math.PI * 40;
  const offset = circumference - (score / 100) * circumference;
  return (
    <circle
      cx="50" cy="50" r="40"
      fill="none"
      stroke={getStrokeColor(score)}
      strokeWidth="6"
      strokeLinecap="round"
      strokeDasharray={circumference}
      strokeDashoffset={offset}
      className="animate-score-ring"
    />
  );
}
