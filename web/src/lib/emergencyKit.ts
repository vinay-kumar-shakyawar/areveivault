/**
 * Printable account sheets, generated entirely client-side (no network).
 *
 * The Emergency Kit holds the email, sign-in URL, a blank line for the master password and
 * the two-step backup codes. It holds no key: an account is opened by the master password and
 * a two-step code. The recovery code gets a sheet of its own, because it must be stored apart
 * from the kit (architecture §9).
 */
import { PDFDocument, StandardFonts, rgb, type PDFFont } from "pdf-lib";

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
  signInUrl: string;
  createdAt: Date;
  /** Two-step backup codes, when they are known (at sign-up, or right after new ones are made). */
  backupCodes?: string[];
}): Promise<Uint8Array> {
  const s = await newSheet("Arevei Vault Emergency Kit", "EMERGENCY KIT");
  const { page, font, bold, mono } = s;

  s.para("Print this page or store it somewhere safe and offline. It has what you need to sign in on a new device when your authenticator app is not at hand.", 10.5, font, black);
  s.y -= 14;

  s.box("Sign-in address", opts.signInUrl);
  s.box("Email", opts.email);
  s.box("Master password (write it by hand, or leave blank and memorize it)", "", { height: 52 });

  const codes = opts.backupCodes ?? [];
  if (codes.length) {
    page.drawText("Two-step backup codes", { x: M, y: s.y, size: 11, font: bold, color: black });
    s.y -= 15;
    page.drawText("Each works once in place of the 6-digit code from your authenticator app.", { x: M, y: s.y, size: 9.5, font, color: muted });
    s.y -= 20;
    const rows = Math.ceil(codes.length / 2);
    codes.forEach((c, i) => page.drawText(c, { x: M + (i < rows ? 0 : 150), y: s.y - (i % rows) * 16, size: 12, font: mono, color: black }));
    s.y -= (rows - 1) * 16 + 30;
  }

  s.para("Signing in takes your email, your master password and a 6-digit code from your authenticator app. Anyone with this page AND your master password can open your vault.", 9.5);
  s.y -= 6;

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
    "4. Your vault opens with the new master password, and every other device is signed out.",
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
