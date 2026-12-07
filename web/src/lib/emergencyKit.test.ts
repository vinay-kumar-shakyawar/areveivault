import { describe, expect, it } from "vitest";
import { PDFDocument } from "pdf-lib";
import { buildEmergencyKit, buildRecoverySheet } from "./emergencyKit";

const base = { email: "owner@example.com", signInUrl: "https://vault.example.com", createdAt: new Date("2026-12-01T00:00:00Z") };
const codes = ["abcde-fghjk", "mnpqr-stvwx", "yz012-34567", "89abc-defgh", "jkmnp-qrstv", "wxyz0-12345", "6789a-bcdef", "ghjkm-npqrs", "tvwxy-z0123", "45678-9abcd"];

async function onePage(bytes: Uint8Array): Promise<void> {
  expect(new TextDecoder().decode(bytes.slice(0, 5))).toBe("%PDF-");
  const pdf = await PDFDocument.load(bytes);
  expect(pdf.getPageCount()).toBe(1);
}

describe("printable account sheets", () => {
  it("builds the Emergency Kit with and without backup codes", async () => {
    const plain = await buildEmergencyKit(base);
    const withCodes = await buildEmergencyKit({ ...base, backupCodes: codes });
    await onePage(plain);
    await onePage(withCodes);
    expect(withCodes.length).toBeGreaterThan(plain.length);
  });

  it("builds the recovery page", async () => {
    await onePage(await buildRecoverySheet({ ...base, recoveryCode: "AVR1-ABCDEF-GHJKMN-PQRSTV-WXYZ01-234" }));
  });
});
