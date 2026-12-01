import { Download } from "lucide-react";
import { Button } from "@arevei/ui";
import { downloadBytes } from "../lib/emergencyKit";

export const formatWhen = (ts: number) => new Date(ts * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

/** A fresh set of two-step backup codes. They are shown once: the server keeps only hashes. */
export function BackupCodes({ codes, email }: { codes: string[]; email: string }) {
  const save = () =>
    downloadBytes(
      [
        "Arevei Vault two-step backup codes",
        `Account: ${email}`,
        `Created: ${new Date().toISOString().slice(0, 10)}`,
        "",
        "Each code works once, in place of the 6-digit code from your authenticator app.",
        "Keep them with your Emergency Kit.",
        "",
        ...codes,
        "",
      ].join("\r\n"),
      "Arevei-Vault-Backup-Codes.txt",
      "text/plain",
    );
  return (
    <div className="space-y-3">
      <ul className="grid grid-cols-2 gap-x-6 gap-y-1.5 rounded border border-line bg-bg px-4 py-3 font-mono text-[14px]" data-testid="backup-codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <p className="text-[12px] text-muted">Each code works once. They are shown only now, so save them with your Emergency Kit. Earlier codes no longer work.</p>
      <Button block onClick={save} data-testid="backup-codes-download">
        <Download aria-hidden /> Download codes
      </Button>
    </div>
  );
}
