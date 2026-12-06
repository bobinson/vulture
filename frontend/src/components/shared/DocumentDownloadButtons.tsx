import { useTranslation } from "react-i18next";
import { DownloadButton } from "@/components/shared/DownloadButton.tsx";
import { useCbomDownload } from "@/hooks/useCbomDownload.ts";
import { CBOM } from "@/lib/cbom.ts";

interface DocumentDownloadButtonsProps {
  auditId: string;
  /** The audit's agent types; the buttons show only when cbom ran. */
  types: readonly string[];
}

/**
 * Feature 0110 (D24): "Download CycloneDX" and "Download CSV", beside Export
 * Report, for an audit that ran the CBOM agent. The document is fetched only
 * on click. When the audit has none (a 404 with a reason) both buttons are
 * disabled and the reason is shown.
 */
export function DocumentDownloadButtons({ auditId, types }: DocumentDownloadButtonsProps) {
  if (!types.includes(CBOM)) return null;
  return <CbomDownloadButtons auditId={auditId} />;
}

function CbomDownloadButtons({ auditId }: { auditId: string }) {
  const { t } = useTranslation();
  const { busy, reason, failed, download } = useCbomDownload(auditId);
  const disabled = busy || reason !== null;
  return (
    <span data-testid="cbom-download-buttons" className="inline-flex items-center gap-1 flex-wrap">
      <DownloadButton label={t("results.downloadCycloneDx")} disabled={disabled} onClick={() => void download("cyclonedx")} />
      <DownloadButton label={t("results.downloadCsv")} disabled={disabled} onClick={() => void download("csv")} />
      {reason && (
        <span role="status" className="text-[11px] text-muted-light">
          {t(`results.pqc.documentReason.${reason}`)}
        </span>
      )}
      {failed && (
        <span role="alert" className="text-[11px] text-danger">
          {t("results.pqc.downloadFailed")}
        </span>
      )}
    </span>
  );
}
