// Builds the public Help Center into <out>/docs. Each page is an HTML fragment in this folder
// (the article body, without <h1>); this file adds the shared head, top bar, topic list and
// previous/next links. No JavaScript: the pages work under the landing page's strict CSP.
//
// To add a page: write <slug>.html here and add it to PAGES below, in reading order.
// Placeholders in fragments: {{APP_URL}} (the vault), {{HOME}} (the landing page),
// {{INSTALL}} (the extension install guide), {{APP_HOST}} (the vault's host name, for display).

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

export const PAGES = [
  { group: "Start here", slug: "getting-started", title: "Create your vault", desc: "Sign up, turn on two-step verification and save your Emergency Kit with its backup codes." },
  { group: "Start here", slug: "sign-in", title: "Sign in, lock and unlock", desc: "Signing in on a new device, unlocking, auto-lock and signing out." },
  { group: "Start here", slug: "import-export", title: "Import and export", desc: "Bring passwords over from Chrome, Bitwarden, 1Password or LastPass, and take your data out." },
  { group: "Using your vault", slug: "items", title: "Add and manage items", desc: "Logins, API keys, SSH keys, servers, notes and files: every item type and field." },
  { group: "Using your vault", slug: "two-factor-codes", title: "Two-factor codes and recovery codes", desc: "Use the built-in authenticator and keep recovery codes where you can find them." },
  { group: "Using your vault", slug: "organize-and-search", title: "Organize and search", desc: "The sidebar, tags, favorites, Trash and search." },
  { group: "Using your vault", slug: "password-generator", title: "Password generator", desc: "Generate strong passwords and passphrases." },
  { group: "Using your vault", slug: "security-checkup", title: "Security check-up", desc: "Find weak, reused, old and breached passwords." },
  { group: "Browser extension", slug: "browser-extension", title: "Browser extension", desc: "Install the extension, autofill logins, and save new passwords as you go." },
  { group: "Account and team", slug: "settings", title: "Settings and devices", desc: "Auto-lock, clipboard clearing, theme, backup and recovery codes, and signed-in devices." },
  { group: "Account and team", slug: "team", title: "Work with a team", desc: "Invite people, approve them, share projects, set access and offboard cleanly." },
  { group: "Account and team", slug: "account-recovery", title: "Lost access and recovery", desc: "What to do if you lose your master password, Emergency Kit, authenticator app, phone or laptop." },
  { group: "Help", slug: "troubleshooting", title: "Troubleshooting and FAQ", desc: "Fixes for common problems and answers to common questions." },
];

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");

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
 * @param {{ out: string, base: string, appUrl: string, appHost: string, headTags: string, bodyTags: string, supportEmail: string }} o
 *   base: prefix that reaches the landing page's folder from a docs page ("../" or e.g. "/welcome/").
 */
export function buildDocs({ out, base, appUrl, appHost, headTags, bodyTags, supportEmail }) {
  const dir = join(out, "docs");
  mkdirSync(dir, { recursive: true });
  const home = `${base}index.html`;
  const fill = (s) => s.replaceAll("{{APP_URL}}", appUrl).replaceAll("{{APP_HOST}}", appHost).replaceAll("{{HOME}}", home).replaceAll("{{INSTALL}}", `${base}install-extension.html`);
  const groups = [...new Set(PAGES.map((p) => p.group))];
  const contact = supportEmail
    ? `<p class="docs-contact">Still stuck? Email <a href="mailto:${esc(supportEmail)}">${esc(supportEmail)}</a>. Never send us your master password, backup codes or recovery code; we will never ask for them.</p>`
    : "";

  const shell = ({ title, desc, current, body }) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${esc(title)} — Arevei Vault Help</title>
  <meta name="description" content="${esc(desc)}">
  <meta name="color-scheme" content="dark light">
  <meta name="theme-color" content="#0a0a0a">
  <link rel="icon" href="${base}favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="${base}tokens.css">
  <link rel="stylesheet" href="${base}styles.css">
${headTags}</head>
<body>
${SPRITE}
  <a class="skip" href="#main">Skip to content</a>
  <header class="nav">
    <div class="wrap nav-inner">
      <a class="brand" href="${home}" aria-label="Arevei Vault home">
        <svg class="brand-mark" width="28" height="28" aria-hidden="true"><use href="#mark"/></svg>
        <span class="brand-word">Arevei <span>Vault</span></span>
      </a>
      <a class="docs-home" href="index.html">Help Center</a>
      <a class="btn btn-sm btn-primary" href="${appUrl}/signup">Create your vault</a>
    </div>
  </header>
  <div class="wrap docs">
    <nav class="docs-nav" aria-label="Help topics">
${groups
  .map(
    (g) => `      <p class="docs-nav-group">${esc(g)}</p>
      <ul>
${PAGES.filter((p) => p.group === g)
  .map((p) => `        <li><a href="${p.slug}.html"${p.slug === current ? ' aria-current="page"' : ""}>${esc(p.title)}</a></li>`)
  .join("\n")}
      </ul>`,
  )
  .join("\n")}
    </nav>
    <main class="docs-main" id="main">
${body}
    </main>
  </div>
${bodyTags}</body>
</html>
`;

  PAGES.forEach((p, i) => {
    const prev = PAGES[i - 1];
    const next = PAGES[i + 1];
    const article = fill(readFileSync(join(here, `${p.slug}.html`), "utf8"));
    if (article.includes("{{")) throw new Error(`unreplaced placeholder in docs/${p.slug}.html`);
    const body = `      <article class="docs-article">
        <p class="eyebrow">${esc(p.group)}</p>
        <h1>${esc(p.title)}</h1>
${article}
        ${contact}
        <nav class="docs-pager" aria-label="More help">
          ${prev ? `<a href="${prev.slug}.html"><span>Previous</span>${esc(prev.title)}</a>` : "<span></span>"}
          ${next ? `<a class="docs-next" href="${next.slug}.html"><span>Next</span>${esc(next.title)}</a>` : "<span></span>"}
        </nav>
      </article>`;
    writeFileSync(join(dir, `${p.slug}.html`), shell({ title: p.title, desc: p.desc, current: p.slug, body }));
  });

  const index = `      <div class="docs-article">
        <p class="eyebrow">Help Center</p>
        <h1>How to use Arevei Vault</h1>
        <p class="section-lede">Step-by-step guides for every part of the vault, the browser extension and team sharing. New here? Start with <a href="getting-started.html">Create your vault</a>.</p>
${groups
  .map(
    (g) => `        <h2>${esc(g)}</h2>
        <ul class="docs-cards">
${PAGES.filter((p) => p.group === g)
  .map((p) => `          <li><a href="${p.slug}.html"><strong>${esc(p.title)}</strong><span>${esc(p.desc)}</span></a></li>`)
  .join("\n")}
        </ul>`,
  )
  .join("\n")}
        ${contact}
      </div>`;
  writeFileSync(
    join(dir, "index.html"),
    shell({ title: "Help Center", desc: "Step-by-step guides for Arevei Vault: the vault, the browser extension, importing, team sharing and account recovery.", current: "", body: index }),
  );
  return PAGES.length + 1;
}
