/**
 * Save a Blob as a file: a temporary object URL on a clicked anchor. Shared
 * by every client-side download (the Markdown report, the CBOM documents).
 */
export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
