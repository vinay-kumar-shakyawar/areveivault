// Builds the company and legal pages into <out>/legal. Each page is an HTML fragment in this
// folder (the body, without <h1>); this file adds the shared head, top bar and, under the text,
// links to the other pages (there is no sidebar: these are single-column reading pages). The pages
// ship no JavaScript and no analytics tags, so they work under the strictest CSP.
//
// To add a page: write <slug>.html here and add it to PAGES below.
// Placeholders in fragments: {{APP_URL}} (the vault), {{HOME}} (the landing page), {{DOCS}} (the
// Help Center), {{REPO_URL}}, {{COMPANY}}, {{SUPPORT_EMAIL}}, {{PRIVACY_EMAIL}}, {{SECURITY_EMAIL}},
// {{COMPANY_DETAILS}} (legal name and registered address, when given), {{GRIEVANCE}} (the grievance
// officer line) and {{UPDATED}} (UPDATED below: change it whenever the wording of a page changes).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

export const UPDATED = "24 December 2026";

export const PAGES = [
  { group: "Legal", slug: "privacy", title: "Privacy Policy", desc: "What Arevei Vault collects, what it can never see, who processes it and your rights.", dated: true },
  { group: "Legal", slug: "terms", title: "Terms of Service", desc: "The terms for using Arevei Vault, including the founding member free-for-life terms.", dated: true },
  { group: "Legal", slug: "subprocessors", title: "Sub-processors", desc: "The companies that process data for Arevei Vault, what each one does and where.", dated: true },
  { group: "Security", slug: "security", title: "Security", desc: "How Arevei Vault encrypts your data, what our servers can see, and how to report a vulnerability." },
  { group: "Company", slug: "about", title: "About", desc: "Who builds Arevei Vault and why." },
  { group: "Company", slug: "contact", title: "Contact and support", desc: "How to reach Arevei Vault support, security and privacy contacts." },
];

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
const mail = (a) => `<a href="mailto:${esc(a)}">${esc(a)}</a>`;

const SPRITE = `  <svg width="0" height="0" class="sprite" aria-hidden="true" focusable="false">
    <defs>
      <linearGradient id="av-silver" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color="#e8e8e8"/>
        <stop offset=".5" stop-color="#a8a9ad"/>
        <stop offset="1" stop-color="#d4d4d4"/>
      </linearGradient>
      <symbol id="mark" viewBox="0 0 32 32">
        <path class="mk-s" d="M16 3.5l10.5 4v7.9c0 6.5-4.4 11.3-10.5 13.6C9.9 26.7 5.5 21.9 5.5 15.4V7.5z" fill="none" stroke-width="1.8" stroke-linejoin="round"/>
        <circle class="mk-f" cx="16" cy="14" r="2.8"/>
        <path class="mk-f" d="M14.7 16h2.6l.9 5.4h-4.4z"/>
      </symbol>
    </defs>
  </svg>`;

/**
 * @param {{ out: string, base: string, appUrl: string, repoUrl: string, company: string, legalName: string,
 *   address: string, grievanceOfficer: string, supportEmail: string, privacyEmail: string, securityEmail: string }} o
 *   base: prefix that reaches the landing page's folder from a legal page ("../" or e.g. "/welcome/").
 */
export function buildLegal({ out, base, appUrl, repoUrl, company, legalName, address, grievanceOfficer, supportEmail, privacyEmail, securityEmail }) {
  const dir = join(out, "legal");
  mkdirSync(dir, { recursive: true });
  const home = `${base}index.html`;
  const companyDetails = legalName || address
    ? `<p>${[legalName && `<strong>${esc(legalName)}</strong>`, address && esc(address)].filter(Boolean).join("<br>")}</p>`
    : "";
  const grievance = grievanceOfficer
    ? `Our Grievance Officer is <strong>${esc(grievanceOfficer)}</strong>, who you can reach at ${mail(privacyEmail)}.`
    : `You can reach our Grievance Officer at ${mail(privacyEmail)}.`;
  const fill = (s) =>
    s
      .replaceAll("{{APP_URL}}", appUrl)
      .replaceAll("{{HOME}}", home)
      .replaceAll("{{DOCS}}", `${base}docs/index.html`)
      .replaceAll("{{REPO_URL}}", repoUrl)
      .replaceAll("{{COMPANY_DETAILS}}", companyDetails)
      .replaceAll("{{COMPANY}}", esc(company))
      .replaceAll("{{GRIEVANCE}}", grievance)
      .replaceAll("{{SUPPORT_EMAIL}}", mail(supportEmail))
      .replaceAll("{{PRIVACY_EMAIL}}", mail(privacyEmail))
      .replaceAll("{{SECURITY_EMAIL}}", mail(securityEmail))
      .replaceAll("{{UPDATED}}", UPDATED);
  for (const p of PAGES) {
    const article = fill(readFileSync(join(here, `${p.slug}.html`), "utf8"));
    if (article.includes("{{")) throw new Error(`unreplaced placeholder in legal/${p.slug}.html`);
    const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${esc(p.title)} — Arevei Vault</title>
  <meta name="description" content="${esc(p.desc)}">
  <meta name="color-scheme" content="dark light">
  <meta name="theme-color" content="#0a0a0a">
  <link rel="icon" href="${base}favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="${base}tokens.css">
  <link rel="stylesheet" href="${base}styles.css">
</head>
<body>
${SPRITE}
  <a class="skip" href="#main">Skip to content</a>
  <header class="nav">
    <div class="wrap nav-inner">
      <a class="brand" href="${home}" aria-label="Arevei Vault home">
        <svg class="brand-mark" width="28" height="28" aria-hidden="true"><use href="#mark"/></svg>
        <span class="brand-word">Arevei <span>Vault</span></span>
      </a>
      <a class="btn btn-sm btn-primary" href="${appUrl}/signup">Create your vault</a>
    </div>
  </header>
  <div class="wrap docs legal">
    <main class="docs-main" id="main">
      <article class="docs-article">
        <p class="eyebrow">${esc(p.group)}</p>
        <h1>${esc(p.title)}</h1>
${p.dated ? `        <p class="muted">Last updated: ${UPDATED}</p>\n` : ""}${article}
        <nav class="legal-links" aria-label="Company and legal pages">
${PAGES.map((x) => `          <a href="${x.slug}.html"${x.slug === p.slug ? ' aria-current="page"' : ""}>${esc(x.title)}</a>`).join("\n")}
          <a href="${base}docs/index.html">Help Center</a>
        </nav>
      </article>
    </main>
  </div>
</body>
</html>
`;
    writeFileSync(join(dir, `${p.slug}.html`), html);
  }
  return PAGES.length;
}
