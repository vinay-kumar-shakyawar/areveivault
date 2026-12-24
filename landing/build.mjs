// Builds the static landing page into landing/dist.
//   node landing/build.mjs            build
//   node landing/build.mjs --serve    build, then serve dist on http://127.0.0.1:4173
// Env: APP_URL (default https://vault.arevei.com; "/" for same-origin links; the self-hosting
// request form posts to APP_URL/api/v1/contact/self-host), EDGE_EXTENSION_URL and EXTENSION_URL (the
// Edge Add-ons and Chrome Web Store listings; the "Add to Edge" / "Add to Chrome" buttons are left
// out while unset), EXTENSION_ZIP_FILE (path to the packaged extension zip; it is copied next to the
// page as arevei-vault-extension.zip and the install guide's button downloads it from there),
// EXTENSION_ZIP_URL (overrides the button's link; default: SITE_URL/arevei-vault-extension.zip, or
// the copied file when EXTENSION_ZIP_FILE is set), ASSET_BASE (default "": relative
// assets; e.g. "/welcome/" when the page is served from a subfolder of the web app's origin),
// SITE_URL (the public address of this page, default https://vault.arevei.com/welcome; link previews
// need absolute URLs, so og:url and og:image are built from it),
// GTM_ID (a Google Tag Manager container id, e.g. GTM-XXXXXXX; adds the tag and loosens the CSP for
// it. Unset: no Google tag),
// X_PIXEL_ID (an X/Twitter ads pixel id, e.g. p3nyd; adds a marketing-cookie banner and loads the
// pixel only after the visitor accepts, see consent.js), X_SIGNUP_EVENT (the pixel's sign-up event
// id, e.g. tw-p3nyd-p3nyf; needs X_PIXEL_ID and builds signup-conversion.html, the page the app
// frames after a sign-up). With GTM_ID and X_PIXEL_ID both unset the pages ship no JavaScript.
// SUPPORT_EMAIL (shown at the foot of every Help Center page under docs/; left out while unset).
// Company and legal pages (legal/): COMPANY_NAME (default "Arevei"), COMPANY_LEGAL_NAME and
// COMPANY_ADDRESS (the registered name and address; both left out while unset), GRIEVANCE_OFFICER
// (the named contact India's DPDP Act asks for; unset: only the privacy address is shown),
// PRIVACY_EMAIL and SECURITY_EMAIL (both default to the support address; these pages show
// support@arevei.com while SUPPORT_EMAIL is unset). SECURITY_EMAIL is also the contact in
// .well-known/security.txt, which the host must serve from the site root.

import { copyFileSync, createReadStream, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { buildDocs, PAGES as DOC_PAGES } from "./docs/build-docs.mjs";
import { buildLegal, PAGES as LEGAL_PAGES } from "./legal/build-legal.mjs";
import { applySeo } from "./seo.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const out = join(here, "dist");

const APP_URL = (process.env.APP_URL || "https://vault.arevei.com").replace(/\/$/, "");
const EXTENSION_URL = (process.env.EXTENSION_URL || "").trim();
if (EXTENSION_URL && !/^https:\/\/[^\s"<>]+$/.test(EXTENSION_URL)) throw new Error("EXTENSION_URL must be an https:// URL");
const EDGE_EXTENSION_URL = (process.env.EDGE_EXTENSION_URL || "").trim();
const REPO_URL = "https://github.com/vinay-kumar-shakyawar/areveivault";
const ASSET_BASE = process.env.ASSET_BASE || "";
const SITE_URL = (process.env.SITE_URL || "https://vault.arevei.com/welcome").trim().replace(/\/$/, "");
if (!/^https:\/\/[^\s"<>]+$/.test(SITE_URL)) throw new Error("SITE_URL must be an https:// URL");
// The install guide downloads the extension from this site, not from a GitHub release: a release
// link is a 404 until a version tag has been published.
const ZIP_NAME = "arevei-vault-extension.zip";
const EXTENSION_ZIP_FILE = (process.env.EXTENSION_ZIP_FILE || "").trim();
if (EXTENSION_ZIP_FILE && !existsSync(EXTENSION_ZIP_FILE)) throw new Error(`EXTENSION_ZIP_FILE not found: ${EXTENSION_ZIP_FILE}`);
const zipOverride = (process.env.EXTENSION_ZIP_URL || "").trim();
const EXTENSION_ZIP_URL = zipOverride || (EXTENSION_ZIP_FILE ? `${ASSET_BASE}${ZIP_NAME}` : `${SITE_URL}/${ZIP_NAME}`);
for (const [k, v] of Object.entries({ EDGE_EXTENSION_URL, EXTENSION_ZIP_URL: zipOverride })) {
  if (v && !/^https:\/\/[^\s"<>]+$/.test(v)) throw new Error(`${k} must be an https:// URL`);
}
const GTM_ID = (process.env.GTM_ID || "").trim();
if (GTM_ID && !/^GTM-[A-Z0-9]+$/.test(GTM_ID)) throw new Error("GTM_ID must look like GTM-XXXXXXX");
// Note: a tag manager runs third-party code with the page's origin. In the single-domain setup
// (/welcome) that is the vault's origin; the CSP below limits it to Google hosts and no inline code.
const gtmTags = GTM_ID
  ? `  <script src="${ASSET_BASE}gtm-init.js"></script>\n  <script async src="https://www.googletagmanager.com/gtm.js?id=${GTM_ID}"></script>\n`
  : "";

const X_PIXEL_ID = (process.env.X_PIXEL_ID || "").trim();
if (X_PIXEL_ID && !/^[a-z0-9]+$/.test(X_PIXEL_ID)) throw new Error("X_PIXEL_ID must look like p3nyd");
const X_SIGNUP_EVENT = (process.env.X_SIGNUP_EVENT || "").trim();
if (X_SIGNUP_EVENT && !/^tw-[a-z0-9]+-[a-z0-9]+$/.test(X_SIGNUP_EVENT)) throw new Error("X_SIGNUP_EVENT must look like tw-p3nyd-p3nyf");
if (X_SIGNUP_EVENT && !X_PIXEL_ID) throw new Error("X_SIGNUP_EVENT needs X_PIXEL_ID");
// The X pixel is third-party code too, and it sets marketing cookies, so it waits for consent:
// consent.js shows the banner below and requests nothing from X until the visitor accepts.
const consentTags = X_PIXEL_ID ? `  <script defer src="${ASSET_BASE}consent.js" data-x-pixel="${X_PIXEL_ID}"></script>
` : "";
const consentBanner = X_PIXEL_ID
  ? `  <p class="consent-reopen"><button type="button" id="consent-open" hidden>Cookie settings</button></p>
  <div class="consent" id="consent" role="region" aria-label="Cookie consent" hidden>
    <p><strong>Cookies.</strong> May we use cookies from Google Analytics to measure visits, and from X (Twitter) to see which of our ads lead to sign-ups? They are never loaded inside your vault.</p>
    <div class="consent-actions">
      <button type="button" class="btn btn-sm btn-ghost" id="consent-decline">Decline</button>
      <button type="button" class="btn btn-sm btn-primary" id="consent-accept">Accept</button>
    </div>
  </div>
`
  : "";

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "fonts"), { recursive: true });

// thanks.html and request-failed.html are where the API sends the visitor after the form post;
// support-thanks.html after the support form (support.html).
// 404.html is what the host serves, with status 404, for any address that isn't a page.
for (const page of ["index.html", "install-extension.html", "thanks.html", "request-failed.html", "support.html", "support-thanks.html", "404.html"]) {
  const html = readFileSync(join(here, page), "utf8")
    // Browsers can't install an extension from a page; the button opens the store listing.
    .replace(/<!--ext-->([\s\S]*?)<!--\/ext-->/g, EXTENSION_URL ? "$1" : "")
    .replace(/<!--edge-->([\s\S]*?)<!--\/edge-->/g, EDGE_EXTENSION_URL ? "$1" : "")
    .replaceAll("{{EDGE_EXTENSION_URL}}", EDGE_EXTENSION_URL)
    .replaceAll("{{EXTENSION_ZIP_URL}}", EXTENSION_ZIP_URL)
    .replaceAll("{{REPO_URL}}", REPO_URL)
    .replaceAll("{{APP_URL}}", APP_URL)
    .replaceAll("{{SITE_URL}}", SITE_URL)
    .replaceAll("{{EXTENSION_URL}}", EXTENSION_URL)
    .replace(/href="(favicon\.svg|tokens\.css|styles\.css|install-extension\.html|docs\/index\.html|legal\/[a-z-]+\.html|fonts\/[^"]+)"/g, (_, f) => `href="${ASSET_BASE}${f}"`)
    .replace(/poster="(launch-film-poster\.jpg)"/g, (_, f) => `poster="${ASSET_BASE}${f}"`)
    .replace("</head>", () => `${gtmTags}${consentTags}</head>`)
    .replace("</body>", () => `${consentBanner}</body>`);
  if (html.includes("{{")) throw new Error(`unreplaced placeholder in ${page}`);
  writeFileSync(join(out, page), html);
}
// The Help Center (landing/docs): static pages one folder down, so every shared file is reached
// through docsBase.
const docsBase = ASSET_BASE || "../";
const SUPPORT_EMAIL = (process.env.SUPPORT_EMAIL || "").trim();
if (SUPPORT_EMAIL && !/^[^\s@"<>]+@[^\s@"<>]+$/.test(SUPPORT_EMAIL)) throw new Error("SUPPORT_EMAIL must be an email address");
buildDocs({
  out,
  base: docsBase,
  appUrl: APP_URL,
  appHost: new URL(/^https?:\/\//.test(APP_URL) ? APP_URL : SITE_URL).host,
  headTags: (gtmTags + consentTags).replaceAll(`src="${ASSET_BASE}`, `src="${docsBase}`),
  bodyTags: consentBanner,
  supportEmail: SUPPORT_EMAIL,
});
// Company and legal pages (landing/legal), one folder down like the Help Center. They carry no
// analytics or consent tags.
const email = (name, fallback) => {
  const v = (process.env[name] || fallback).trim();
  if (!/^[^\s@"<>]+@[^\s@"<>]+$/.test(v)) throw new Error(`${name} must be an email address`);
  return v;
};
const LEGAL_SUPPORT = SUPPORT_EMAIL || "support@arevei.com";
const SECURITY_EMAIL = email("SECURITY_EMAIL", LEGAL_SUPPORT);
buildLegal({
  out,
  base: docsBase,
  appUrl: APP_URL,
  repoUrl: REPO_URL,
  company: (process.env.COMPANY_NAME || "Arevei").trim(),
  legalName: (process.env.COMPANY_LEGAL_NAME || "").trim(),
  address: (process.env.COMPANY_ADDRESS || "").trim(),
  grievanceOfficer: (process.env.GRIEVANCE_OFFICER || "").trim(),
  supportEmail: LEGAL_SUPPORT,
  privacyEmail: email("PRIVACY_EMAIL", LEGAL_SUPPORT),
  securityEmail: SECURITY_EMAIL,
});
// RFC 9116. Expires must stay in the future, so it is set a year ahead on every build.
const siteOrigin = new URL(SITE_URL).origin;
const expires = new Date(Date.now() + 365 * 864e5).toISOString().replace(/\.\d+Z$/, "Z");
mkdirSync(join(out, ".well-known"), { recursive: true });
writeFileSync(
  join(out, ".well-known", "security.txt"),
  `Contact: mailto:${SECURITY_EMAIL}\nContact: ${REPO_URL}/security/advisories/new\nExpires: ${expires}\nPreferred-Languages: en\nCanonical: ${siteOrigin}/.well-known/security.txt\nPolicy: ${siteOrigin}/security\n`,
);
copyFileSync(join(here, "styles.css"), join(out, "styles.css"));
copyFileSync(join(here, "launch-film-poster.jpg"), join(out, "launch-film-poster.jpg"));
copyFileSync(join(here, "og-image.png"), join(out, "og-image.png"));
// The Organization logo in the home page's structured data (Google wants at least 112 px).
copyFileSync(join(here, "logo-512.png"), join(out, "logo-512.png"));
// The logo at the top of every email the API sends (server/src/mail.rs links PUBLIC_ORIGIN/welcome/email/logo-mark.png).
mkdirSync(join(out, "email"), { recursive: true });
copyFileSync(join(here, "email", "logo-mark.png"), join(out, "email", "logo-mark.png"));
copyFileSync(join(root, "packages/ui/src/tokens.css"), join(out, "tokens.css"));
if (GTM_ID) copyFileSync(join(here, "gtm-init.js"), join(out, "gtm-init.js"));
if (X_PIXEL_ID) copyFileSync(join(here, "consent.js"), join(out, "consent.js"));
// The sign-up conversion page: no tag manager, no banner, nothing but the one event. The app shows
// it in a sandboxed iframe (web/src/lib/conversion.ts); the host must serve it with the headers
// described in web/csp.txt.
if (X_SIGNUP_EVENT) {
  const page = readFileSync(join(here, "signup-conversion.html"), "utf8")
    .replace('src="signup-conversion.js"', `src="${ASSET_BASE}signup-conversion.js"`)
    .replaceAll("{{X_PIXEL_ID}}", X_PIXEL_ID)
    .replaceAll("{{X_SIGNUP_EVENT}}", X_SIGNUP_EVENT);
  writeFileSync(join(out, "signup-conversion.html"), page);
  copyFileSync(join(here, "signup-conversion.js"), join(out, "signup-conversion.js"));
}
if (EXTENSION_ZIP_FILE) copyFileSync(EXTENSION_ZIP_FILE, join(out, ZIP_NAME));

// Canonicals, social tags, structured data, robots.txt, sitemap.xml, llms.txt (see seo.mjs).
// CLEAN_URLS=1 when the host serves pages without ".html" (web/vercel.json sets cleanUrls).
// SAME_AS: comma-separated profile URLs (LinkedIn, X, Product Hunt…) for the Organization schema.
const SAME_AS = (process.env.SAME_AS || "").split(",").map((s) => s.trim()).filter(Boolean);
for (const u of SAME_AS) if (!/^https:\/\/[^\s"<>]+$/.test(u)) throw new Error("SAME_AS entries must be https:// URLs");
const indexed = applySeo({
  out,
  src: here,
  siteUrl: SITE_URL,
  cleanLinks: process.env.CLEAN_URLS === "1",
  supportEmail: LEGAL_SUPPORT,
  sameAs: SAME_AS,
  docs: DOC_PAGES,
  legal: LEGAL_PAGES,
});
console.log(`seo: ${indexed} pages in sitemap.xml`);

// Self-hosted fonts from the web app's @fontsource packages (no Google Fonts / CDNs).
const fontDirs = [
  join(root, "web/node_modules/@fontsource/inter/files"),
  join(root, "web/node_modules/@fontsource/jetbrains-mono/files"),
];
const fonts = [
  "inter-latin-400-normal.woff2",
  "inter-latin-500-normal.woff2",
  "inter-latin-600-normal.woff2",
  "inter-latin-700-normal.woff2",
  "jetbrains-mono-latin-400-normal.woff2",
  "jetbrains-mono-latin-500-normal.woff2",
];
for (const f of fonts) {
  const src = fontDirs.map((d) => join(d, f)).find(existsSync);
  if (!src) throw new Error(`font ${f} not found; run pnpm install first`);
  copyFileSync(src, join(out, "fonts", f));
}

writeFileSync(
  join(out, "favicon.svg"),
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#e8e8e8"/><stop offset=".5" stop-color="#a8a9ad"/><stop offset="1" stop-color="#d4d4d4"/></linearGradient></defs><rect width="32" height="32" rx="7" fill="#0a0a0a"/><path d="M16 4.5l9.5 3.6v7.2c0 5.9-4 10.2-9.5 12.3-5.5-2.1-9.5-6.4-9.5-12.3V8.1z" fill="none" stroke="url(#g)" stroke-width="1.8" stroke-linejoin="round"/><circle cx="16" cy="14" r="2.6" fill="url(#g)"/><path d="M14.8 15.8h2.4l.8 5h-4z" fill="url(#g)"/></svg>`,
);

// The page itself needs no JavaScript, so without GTM_ID and X_PIXEL_ID it ships with the strictest policy. The
// only form posts to the vault API, which answers with a redirect back to this site. media-src
// allows the launch film; it is fetched only when the visitor presses play. With GTM_ID the policy
// also admits Google Tag Manager and Google Analytics, and nothing inline. With X_PIXEL_ID it admits
// X's pixel script and the hosts that script reports to.
// Keep this policy in step with landing/vercel.json and the /welcome rule in web/vercel.json.
const formAction = /^https?:\/\//.test(APP_URL) ? `'self' ${new URL(APP_URL).origin}` : "'self'";
const X_HOSTS = "https://analytics.twitter.com https://analytics.x.com https://t.co";
const scriptSrc = [GTM_ID && "https://www.googletagmanager.com", X_PIXEL_ID && "https://static.ads-twitter.com"].filter(Boolean);
const connectSrc = [GTM_ID && "https://*.google-analytics.com https://*.analytics.google.com https://*.googletagmanager.com", X_PIXEL_ID && X_HOSTS].filter(Boolean);
const imgSrc = [GTM_ID && "https://*.google-analytics.com https://*.googletagmanager.com", X_PIXEL_ID && X_HOSTS].filter(Boolean);
const jsCsp = scriptSrc.length ? `script-src 'self' ${scriptSrc.join(" ")}; connect-src ${connectSrc.join(" ")}; ` : "";
const csp =
  `default-src 'none'; ${jsCsp}style-src 'self'; font-src 'self'; img-src ${["'self' data:", ...imgSrc].join(" ")}; media-src https://res.cloudinary.com; base-uri 'none'; form-action ${formAction}; frame-ancestors 'none'; upgrade-insecure-requests`;
writeFileSync(
  join(out, "_headers"),
  `/*\n  Content-Security-Policy: ${csp}\n  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: no-referrer\n  Permissions-Policy: camera=(), microphone=(), geolocation=()\n`,
);

console.log(`built landing → ${out} (APP_URL=${APP_URL})`);

if (process.argv.includes("--serve")) {
  const types = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".jpg": "image/jpeg", ".png": "image/png", ".woff2": "font/woff2" };
  createServer((req, res) => {
    const path = normalize(decodeURIComponent(new URL(req.url, "http://x").pathname)).replace(/^([/\\])+/, "");
    let file = join(out, path || "index.html");
    if (!file.startsWith(out) || !existsSync(file) || statSync(file).isDirectory()) file = join(out, "index.html");
    res.writeHead(200, { "Content-Type": types[extname(file)] || "application/octet-stream", "Content-Security-Policy": csp });
    createReadStream(file).pipe(res);
  }).listen(4173, "127.0.0.1", () => console.log("serving on http://127.0.0.1:4173"));
}
