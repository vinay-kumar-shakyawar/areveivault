/**
 * Printable account sheets, generated entirely client-side (no network).
 *
 * The Emergency Kit holds the email, sign-in URL, Secret Key, a blank line for the master
 * password, a QR setup code for adding devices (architecture §6.1) and, at sign-up, the
 * two-step backup codes. The recovery code gets a sheet of its own, because it must be stored
 * apart from the kit (architecture §9).
 */
import { PDFDocument, StandardFonts, rgb, type PDFFont } from "pdf-lib";
import { qrMatrix } from "./qr";

export function setupCode(email: string, secretKey: string, url: string): string {
  const p = new URLSearchParams({ email, secret_key: secretKey, url });
  return `arevei-vault://setup?${p.toString()}`;
}

const black = rgb(0.04, 0.04, 0.04);
const muted = rgb(0.42, 0.42, 0.42);
const line = rgb(0.85, 0.85, 0.85);
const M = 56;

/** An A4 page with the header bar, and helpers that draw downwards from `s.y`. */
async function newSheet(title: string, subtitle: string) {
  const pdf = await PDFDocument.create();
  pdf.setTitle(title);
  pdf.setCreator("Arevei Vault");
  pdf.setProducer("Arevei Vault (generated in your browser)");
  const page = pdf.addPage([595.28, 841.89]); // A4
  const font = await pdf.embedFont(StandardFonts.Helvetica);
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold);
  const mono = await pdf.embedFont(StandardFonts.Courier);
  const W = page.getWidth();

  page.drawRectangle({ x: 0, y: 760, width: W, height: 82, color: black });
  page.drawText("Arevei Vault", { x: M, y: 800, size: 22, font: bold, color: rgb(0.96, 0.96, 0.96) });
  page.drawText(subtitle, { x: M, y: 780, size: 10, font, color: rgb(0.75, 0.75, 0.75) });

  const s = {
    pdf,
    page,
    font,
    bold,
    mono,
    W,
    y: 720,
    para(text: string, size = 10, f: PDFFont = font, color = muted) {
      let lineText = "";
      for (const w of text.split(" ")) {
        const next = lineText ? `${lineText} ${w}` : w;
        if (f.widthOfTextAtSize(next, size) > W - 2 * M) {
          page.drawText(lineText, { x: M, y: s.y, size, font: f, color });
          s.y -= size + 5;
          lineText = w;
        } else lineText = next;
      }
      if (lineText) {
        page.drawText(lineText, { x: M, y: s.y, size, font: f, color });
        s.y -= size + 5;
      }
    },
    box(label: string, value: string, opts: { mono?: boolean; height?: number } = {}) {
      const h = opts.height ?? 46;
      page.drawText(label.toUpperCase(), { x: M, y: s.y, size: 8.5, font: bold, color: muted });
      s.y -= 8;
      page.drawRectangle({ x: M, y: s.y - h, width: W - 2 * M, height: h, borderColor: line, borderWidth: 1 });
      if (value) {
        page.drawText(value, { x: M + 12, y: s.y - h / 2 - 5, size: opts.mono ? 14 : 12, font: opts.mono ? mono : font, color: black });
      }
      s.y -= h + 22;
    },
  };
  return s;
}

export async function buildEmergencyKit(opts: {
  email: string;
  secretKey: string;
  signInUrl: string;
  createdAt: Date;
  /** Two-step backup codes, when they are known (at sign-up, or right after new ones are made). */
  backupCodes?: string[];
}): Promise<Uint8Array> {
  const s = await newSheet("Arevei Vault Emergency Kit", "EMERGENCY KIT");
  const { page, font, bold, mono } = s;

  s.para("Print this page or store it somewhere safe and offline. You need it to sign in on a new device or to recover your account.", 10.5, font, black);
  s.y -= 14;

  s.box("Sign-in address", opts.signInUrl);
  s.box("Email", opts.email);
  s.box("Secret Key", opts.secretKey, { mono: true });
  s.box("Master password (write it by hand, or leave blank and memorize it)", "", { height: 52 });

  // QR setup code
  const m = qrMatrix(setupCode(opts.email, opts.secretKey, opts.signInUrl));
  const cell = 3.2;
  const qrSize = m.size * cell;
  const qx = M;
  const top = s.y;
  const qy = top - qrSize;
  page.drawRectangle({ x: qx - 6, y: qy - 6, width: qrSize + 12, height: qrSize + 12, color: rgb(1, 1, 1), borderColor: line, borderWidth: 1 });
  for (let r = 0; r < m.size; r++) {
    for (let c = 0; c < m.size; c++) {
      if (m.isDark(r, c)) page.drawRectangle({ x: qx + c * cell, y: qy + (m.size - 1 - r) * cell, width: cell, height: cell, color: black });
    }
  }
  const tx = qx + qrSize + 24;
  page.drawText("Setup code", { x: tx, y: top - 14, size: 11, font: bold, color: black });
  const note = [
    "Scan to add a new device. It contains your email,",
    "sign-in address and Secret Key — but never your",
    "master password. Anyone with this page AND your",
    "master password can open your vault.",
  ];
  note.forEach((l, i) => page.drawText(l, { x: tx, y: top - 32 - i * 14, size: 9.5, font, color: muted }));

  // Backup codes sit beside the QR code, under its note.
  let bottom = qy;
  const codes = opts.backupCodes ?? [];
  if (codes.length) {
    let cy = top - 104;
    page.drawText("Two-step backup codes", { x: tx, y: cy, size: 11, font: bold, color: black });
    cy -= 14;
    page.drawText("Each works once in place of the 6-digit code.", { x: tx, y: cy, size: 9.5, font, color: muted });
    cy -= 16;
    const rows = Math.ceil(codes.length / 2);
    codes.forEach((c, i) => page.drawText(c, { x: tx + (i < rows ? 0 : 110), y: cy - (i % rows) * 13, size: 10.5, font: mono, color: black }));
    bottom = Math.min(bottom, cy - (rows - 1) * 13 - 4);
  }
  s.y = bottom - 32;

  s.para("Forgot your master password? Arevei cannot reset it. If you created a recovery code, use it with the “Forgot master password?” link on the sign-in page. Without one, your organization's administrators can restore your access to shared client projects, but items in your Personal Vault cannot be recovered.", 9.5);
  s.y -= 6;
  s.para(`Created ${opts.createdAt.toISOString().slice(0, 10)}. This document was generated in your browser and was never sent to Arevei's servers.`, 8.5);

  return s.pdf.save();
}

/** The recovery code on a page of its own, to be stored apart from the Emergency Kit. */
export async function buildRecoverySheet(opts: { email: string; recoveryCode: string; signInUrl: string; createdAt: Date }): Promise<Uint8Array> {
  const s = await newSheet("Arevei Vault Recovery Code", "RECOVERY CODE");
  const { font } = s;

  s.para("This code replaces a forgotten master password. Print this page and keep it somewhere safe and offline.", 10.5, font, black);
  s.y -= 14;

  s.box("Sign-in address", opts.signInUrl);
  s.box("Email", opts.email);
  s.box("Recovery code", opts.recoveryCode, { mono: true });

  s.para("Keep this page apart from your Emergency Kit.", 10.5, s.bold, black);
  s.y -= 2;
  s.para("Anyone who has this code, access to your email inbox and one of your two-step codes can set a new master password and open your vault. Do not store it in the same place as the Emergency Kit, in your email, or in a photo on your phone.");
  s.y -= 10;

  s.para("How to use it", 10.5, s.bold, black);
  s.y -= 2;
  [
    "1. On the sign-in page, choose “Forgot master password?” and enter your email.",
    "2. Open the link we email you. It works for one hour.",
    "3. Enter this recovery code, a code from your authenticator app (or a backup code), and a new master password.",
    "4. Save the new Emergency Kit you are given. Your Secret Key changes, and every other device is signed out.",
  ].forEach((t) => s.para(t));
  s.y -= 10;

  s.para("The code works once. After a recovery, or if this page is lost, create a new code in Settings. Creating a new code makes this one useless.");
  s.y -= 6;
  s.para(`Created ${opts.createdAt.toISOString().slice(0, 10)}. This document was generated in your browser and was never sent to Arevei's servers.`, 8.5);

  return s.pdf.save();
}

export function downloadBytes(bytes: Uint8Array | string, filename: string, mime: string): void {
  const blob = new Blob([bytes as BlobPart], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
