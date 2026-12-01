import { describe, expect, it } from "vitest";
import { PDFDocument } from "pdf-lib";
import { buildEmergencyKit, buildRecoverySheet, setupCode } from "./emergencyKit";

const base = { email: "owner@example.com", signInUrl: "https://vault.example.com", createdAt: new Date("2026-12-01T00:00:00Z") };
const codes = ["abcde-fghjk", "mnpqr-stvwx", "yz012-34567", "89abc-defgh", "jkmnp-qrstv", "wxyz0-12345", "6789a-bcdef", "ghjkm-npqrs", "tvwxy-z0123", "45678-9abcd"];

async function onePage(bytes: Uint8Array): Promise<void> {
  expect(new TextDecoder().decode(bytes.slice(0, 5))).toBe("%PDF-");
  const pdf = await PDFDocument.load(bytes);
  expect(pdf.getPageCount()).toBe(1);
}

describe("printable account sheets", () => {
  it("builds the Emergency Kit with and without backup codes", async () => {
    const secretKey = "AV1-ABCDEF-GHJKMN-PQRSTV-WXYZ01-234";
    const plain = await buildEmergencyKit({ ...base, secretKey });
    const withCodes = await buildEmergencyKit({ ...base, secretKey, backupCodes: codes });
    await onePage(plain);
    await onePage(withCodes);
    expect(withCodes.length).toBeGreaterThan(plain.length);
  });

  it("builds the recovery page", async () => {
    await onePage(await buildRecoverySheet({ ...base, recoveryCode: "AVR1-ABCDEF-GHJKMN-PQRSTV-WXYZ01-234" }));
  });

  it("keeps the setup code free of anything but email, Secret Key and address", () => {
    const u = new URL(setupCode("a@b.co", "AV1-X", "https://v.example"));
    expect([...u.searchParams.keys()]).toEqual(["email", "secret_key", "url"]);
  });
});
