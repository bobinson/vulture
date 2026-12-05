import { useCallback, useState } from "react";
import { api } from "@/lib/api.ts";
import { cbomDocumentReason, cbomFileName, type CbomDocumentReason, type CbomFormat } from "@/lib/cbom.ts";
import { downloadBlob } from "@/lib/download.ts";

interface CbomDownloadState {
  /** A download is in flight. */
  busy: boolean;
  /** Why the audit has no document (a 404); set once, never cleared. */
  reason: CbomDocumentReason | null;
  /** The last download failed for another reason; a retry may work. */
  failed: boolean;
}

const IDLE: CbomDownloadState = { busy: false, reason: null, failed: false };
const BUSY: CbomDownloadState = { ...IDLE, busy: true };

function failure(err: unknown): CbomDownloadState {
  const reason = cbomDocumentReason(err);
  return { busy: false, reason, failed: reason === null };
}

/**
 * Feature 0110: fetch one of an audit's CBOM documents on demand and save it.
 * A 404 with a known reason means there is no document at all, so the reason
 * stays and the caller disables its buttons; any other error can be retried.
 */
export function useCbomDownload(auditId: string) {
  const [state, setState] = useState<CbomDownloadState>(IDLE);
  const download = useCallback(
    async (format: CbomFormat) => {
      setState(BUSY);
      try {
        const blob = await api.getCbomDocument(auditId, format);
        downloadBlob(blob, cbomFileName(auditId, format));
        setState(IDLE);
      } catch (err) {
        setState(failure(err));
      }
    },
    [auditId],
  );
  return { ...state, download };
}
