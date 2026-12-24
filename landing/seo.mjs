// Search-engine layer for the built site, run by build.mjs after every page is written to <out>.
// It never changes what a visitor reads; it adds what crawlers need:
//   - a self-referencing canonical URL on every indexable page, and "noindex" on utility pages
//   - Open Graph and X (Twitter) card tags on pages that don't set their own
//   - JSON-LD structured data: Organization, WebSite, SoftwareApplication and FAQPage on the home
//     page; BreadcrumbList on every other page
//   - robots.txt, sitemap.xml, llms.txt and the IndexNow key file (moved to the site root by
//     deploy/vercel/build-web.sh)
// With cleanLinks, internal links become absolute, extension-less paths (/welcome/legal/privacy),
// which is what the host serves with Vercel's cleanUrls. Absolute links matter because the same
// page is reachable as /welcome and /welcome/ and the 404 page is served at any depth.

import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, posix, relative } from "node:path";

// The IndexNow key (https://www.indexnow.org). Not a secret: search engines fetch it from
// /<key>.txt to confirm that a ping for this host comes from its owner. scripts/indexnow.mjs uses it.
export const INDEXNOW_KEY = "ddc8b746fd5470d42b29db4aa820ebed";

// Pages that must stay out of search results: form results, the sandboxed conversion frame, 404.
const NOINDEX = new Set(["thanks.html", "request-failed.html", "support-thanks.html", "signup-conversion.html", "404.html"]);
// Left untouched: it runs inside a sandboxed iframe with its own strict policy.
const SKIP = new Set(["signup-conversion.html"]);

const decode = (s) =>
  s
    .replace(/<[^>]+>/g, "")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&rsquo;|&lsquo;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
const attr = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
// JSON inside <script> must not be able to close the tag.
const ldJson = (data) => `  <script type="application/ld+json">${JSON.stringify(data).replace(/</g, "\\u003c")}</script>\n`;

const walk = (d) => readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : [join(d, f)]));

/** Last commit date (YYYY-MM-DD) of a source file, or null when git history is unavailable. */
function lastCommitDate(file) {
  try {
    const d = execFileSync("git", ["log", "-1", "--format=%cs", "--", file], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    return /^\d{4}-\d{2}-\d{2}$/.test(d) ? d : null;
  } catch {
    return null;
  }
}

/**
 * @param {{ out: string, src: string, siteUrl: string, cleanLinks: boolean, supportEmail: string,
 *   sameAs: string[], docs: {slug: string, title: string, desc: string}[], legal: {slug: string, title: string, desc: string}[] }} o
 *   src: the landing/ source folder (for sitemap dates); siteUrl: the public address of the home page.
 */
export function applySeo({ out, src, siteUrl, cleanLinks, supportEmail, sameAs, docs, legal }) {
  const site = new URL(siteUrl);
  const origin = site.origin;
  const base = site.pathname.replace(/\/$/, ""); // "/welcome", or "" when the site is at the root
  const home = origin + (base || "/");
  const ORG = `${origin}/#organization`;
  const APP = `${origin}/#software`;

  // "legal/privacy.html" -> "/welcome/legal/privacy"; "docs/index.html" -> "/welcome/docs".
  const cleanPath = (rel) => {
    const p = rel.replace(/(^|\/)index\.html$/, "$1").replace(/\.html$/, "").replace(/\/$/, "");
    return `${base}/${p}`.replace(/\/$/, "") || "/";
  };
  const urlOf = (rel) => origin + cleanPath(rel);

  // Resolve every relative or same-site link against the file's real folder and make it absolute;
  // drop ".html" and "index.html" so links point straight at the canonical URL (no redirect hop).
  const fixLinks = (html, rel) => {
    const dir = posix.dirname(`${base}/${rel}`);
    return html.replace(/\b(href|src|poster)="([^"]*)"/g, (m, name, value) => {
      if (!value || /^(#|[a-z][a-z0-9+.-]*:|\/\/)/i.test(value)) return m;
      const cut = value.search(/[?#]/);
      const path = cut === -1 ? value : value.slice(0, cut);
      const suffix = cut === -1 ? "" : value.slice(cut);
      if (!path) return m;
      let abs = path.startsWith("/") ? path : posix.join(dir, path);
      if (abs.endsWith(".html") && (!base || abs === base || abs.startsWith(`${base}/`))) {
        abs = cleanPath(abs.slice(base.length + 1));
      }
      return `${name}="${abs}${suffix}"`;
    });
  };

  const crumbs = (items) => ({
    "@context": "https://schema.org",
    "@type": "BreadcrumbList",
    itemListElement: items.map(([name, item], i) => ({ "@type": "ListItem", position: i + 1, name, item })),
  });

  const homeGraph = (html, description) => {
    const faq = [...html.matchAll(/<details>\s*<summary>([\s\S]*?)<\/summary>\s*<p>([\s\S]*?)<\/p>\s*<\/details>/g)].map((m) => ({
      "@type": "Question",
      name: decode(m[1]),
      acceptedAnswer: { "@type": "Answer", text: decode(m[2]) },
    }));
    const graph = [
      {
        "@type": "Organization",
        "@id": ORG,
        name: "Arevei",
        url: "https://www.arevei.com/",
        logo: { "@type": "ImageObject", url: `${home.replace(/\/$/, "")}/logo-512.png`, width: 512, height: 512 },
        email: supportEmail,
        contactPoint: { "@type": "ContactPoint", contactType: "customer support", email: supportEmail, availableLanguage: ["en"] },
        ...(sameAs.length ? { sameAs } : {}),
      },
      { "@type": "WebSite", "@id": `${origin}/#website`, url: home, name: "Arevei Vault", inLanguage: "en", publisher: { "@id": ORG } },
      {
        "@type": "SoftwareApplication",
        "@id": APP,
        name: "Arevei Vault",
        url: home,
        description,
        applicationCategory: "SecurityApplication",
        operatingSystem: "Web browser, Chrome, Microsoft Edge, Brave",
        image: `${home.replace(/\/$/, "")}/og-image.png`,
        publisher: { "@id": ORG },
        offers: {
          "@type": "Offer",
          name: "Founding 50",
          price: "0",
          priceCurrency: "USD",
          description: "Free for life for the first 50 founders. No card required.",
          url: `${home}#pricing`,
        },
      },
    ];
    if (faq.length) graph.push({ "@type": "FAQPage", "@id": `${home}#faq`, mainEntity: faq });
    return { "@context": "https://schema.org", "@graph": graph };
  };

  const sitemap = [];
  for (const file of walk(out).filter((f) => f.endsWith(".html"))) {
    const rel = relative(out, file).split("\\").join("/");
    if (SKIP.has(rel)) continue;
    let html = readFileSync(file, "utf8");
    const noindex = NOINDEX.has(rel);
    const canonical = urlOf(rel);
    const title = decode(/<title>([\s\S]*?)<\/title>/.exec(html)?.[1] ?? "Arevei Vault");
    const description = decode(/<meta name="description" content="([^"]*)"/.exec(html)?.[1] ?? "");

    if (cleanLinks) html = fixLinks(html, rel);

    let head = "";
    if (noindex) {
      if (!/<meta name="robots"/.test(html)) head += `  <meta name="robots" content="noindex">\n`;
    } else {
      head += `  <link rel="canonical" href="${attr(canonical)}">\n`;
      if (!/property="og:title"/.test(html)) {
        const image = `${home.replace(/\/$/, "")}/og-image.png`;
        head += [
          `  <meta property="og:type" content="${rel === "index.html" ? "website" : "article"}">`,
          `  <meta property="og:site_name" content="Arevei Vault">`,
          `  <meta property="og:title" content="${attr(title)}">`,
          description && `  <meta property="og:description" content="${attr(description)}">`,
          `  <meta property="og:url" content="${attr(canonical)}">`,
          `  <meta property="og:image" content="${attr(image)}">`,
          `  <meta property="og:image:width" content="1200">`,
          `  <meta property="og:image:height" content="630">`,
          `  <meta property="og:image:alt" content="Arevei Vault. Every key to your company. One vault only you can open.">`,
          `  <meta name="twitter:card" content="summary_large_image">`,
          "",
        ]
          .filter((l) => l !== false && l !== "")
          .join("\n") + "\n";
      }
      // Structured data.
      const short = title.replace(/ — Arevei Vault( Help)?$/, "");
      if (rel === "index.html") head += ldJson(homeGraph(html, description));
      else if (rel === "docs/index.html") head += ldJson(crumbs([["Arevei Vault", home], ["Help Center", canonical]]));
      else if (rel.startsWith("docs/")) head += ldJson(crumbs([["Arevei Vault", home], ["Help Center", urlOf("docs/index.html")], [short, canonical]]));
      else head += ldJson(crumbs([["Arevei Vault", home], [short, canonical]]));

      const source = rel === "docs/index.html" ? join(src, "docs", "build-docs.mjs") : join(src, rel);
      sitemap.push({ loc: canonical, lastmod: lastCommitDate(source), priority: rel === "index.html" ? "1.0" : rel.startsWith("legal/") ? "0.3" : "0.7" });
    }
    html = html.replace("</head>", () => `${head}</head>`);
    writeFileSync(file, html);
  }

  sitemap.sort((a, b) => Number(b.priority) - Number(a.priority) || a.loc.localeCompare(b.loc));
  writeFileSync(
    join(out, "sitemap.xml"),
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${sitemap
      .map((u) => `  <url>\n    <loc>${attr(u.loc)}</loc>\n${u.lastmod ? `    <lastmod>${u.lastmod}</lastmod>\n` : ""}    <priority>${u.priority}</priority>\n  </url>`)
      .join("\n")}\n</urlset>\n`,
  );

  // The vault app (/, /signin, /signup) is crawlable but sends X-Robots-Tag: noindex (web/vercel.json),
  // so it is not blocked here: a blocked page's noindex can't be seen. Only the API is off limits.
  writeFileSync(join(out, "robots.txt"), `User-agent: *\nDisallow: /api/\nAllow: /\n\nSitemap: ${origin}/sitemap.xml\n`);
  writeFileSync(join(out, `${INDEXNOW_KEY}.txt`), INDEXNOW_KEY);

  // https://llmstxt.org: a plain summary for AI assistants that answer questions about the product.
  const link = (rel, title, desc) => `- [${title}](${urlOf(rel)}): ${desc}`;
  writeFileSync(
    join(out, "llms.txt"),
    `# Arevei Vault

> Arevei Vault is a zero-knowledge password manager built for solo founders and small teams: one encrypted vault for a company's logins, two-factor (2FA) codes, recovery codes, API keys and SSH keys. Made by Arevei.

Key facts:

- Encryption happens on the user's device. Arevei's servers store only encrypted data and cannot read item names, URLs, usernames, passwords or notes.
- Signing in needs the email, the master password and a code from an authenticator app (two-step verification is set up at sign-up). The printable Emergency Kit holds ten backup codes. Encryption keys are derived from the master password with Argon2id, and the password itself never leaves the device (OPAQUE sign-in). Arevei cannot reset a forgotten master password; a recovery code created in Settings can replace it.
- Built-in authenticator: stores 2FA (TOTP) secrets and shows the codes, so the codes are backed up with the vault instead of living on one phone.
- Item types: logins, 2FA codes, recovery codes, API keys, SSH keys, servers and secure notes, organised by client and project.
- Browser extension for Chrome, Microsoft Edge and Brave with phishing-resistant autofill (it only fills on the exact site a login belongs to) and save prompts.
- Imports from Chrome, Bitwarden, 1Password and LastPass. Export as an encrypted backup or a plain CSV.
- Security check-up for weak, reused, old and breached passwords (breach check uses k-anonymity; only a 5-character hash prefix leaves the device).
- Teams: share one project (not the whole vault) with up to 5 people, with read-only or copy-only access, an activity log and one-step offboarding.
- Pricing: the first 50 founders get the hosted vault free for life (no card). After 50, new sign-ups join a waitlist. A self-hosted, dedicated instance managed by Arevei is available on a custom quote.
- Works in any modern browser, including on phones. A native iPhone app is on the roadmap.

## Product

- [Arevei Vault home](${home}): what it is, features, security model, pricing and FAQ
- [Create a vault](${origin}/signup): sign up (free for the first 50 founders)
${link("install-extension.html", "Install the browser extension", "set up the extension in Edge, Chrome or Brave")}
${link("support.html", "Get help", "contact the support team")}

## Help Center

${docs.map((p) => link(`docs/${p.slug}.html`, p.title, p.desc)).join("\n")}

## Company and legal

${legal.map((p) => link(`legal/${p.slug}.html`, p.title, p.desc)).join("\n")}
`,
  );
  return sitemap.length;
}
