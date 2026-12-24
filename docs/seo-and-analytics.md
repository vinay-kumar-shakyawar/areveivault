# SEO and analytics

How the public site (vault.arevei.com/welcome) is set up for search engines and measurement,
and what to do after each deploy. The app itself (/, /signin, /signup) never loads any
third-party script.

## URLs

| Page | Canonical URL |
| --- | --- |
| Home | `https://vault.arevei.com/welcome` |
| Help Center | `/welcome/docs`, `/welcome/docs/<slug>` |
| Company and legal | `/welcome/legal/<slug>` (about, contact, privacy, terms, security, subprocessors) |
| Install guide | `/welcome/install-extension` |
| Support | `/welcome/support` |

- `web/vercel.json` sets `cleanUrls`: `/welcome/legal/privacy.html` redirects (308) to
  `/welcome/legal/privacy`. Short aliases (`/privacy`, `/about`, `/support`, `/help`, `/docs`,
  `/install`) redirect permanently. `/pricing` redirects temporarily to `/welcome#pricing` until a
  real pricing page exists.
- `/` redirects to `/welcome` only for visitors without a session cookie, so it stays a 307.
- Only `/`, `/signin` and `/signup` serve the app. Any other unknown address returns the branded
  `404.html` with status 404.
- The app routes send `X-Robots-Tag: noindex`; `/api/*` sends `noindex, nofollow`. Any host other
  than vault.arevei.com (the `*.vercel.app` preview copies) sends `noindex` for everything.
- `landing/vercel.json` (the old `arevei-vault-landing` project) now redirects every path to the
  same page on vault.arevei.com. Redeploy that project once, or delete it in Vercel.

## What the build generates (`landing/seo.mjs`)

- A self-referencing canonical on every indexable page; `noindex` on thanks, request-failed,
  support-thanks, signup-conversion and 404.
- Open Graph and X card tags on every page (the home page keeps its own hand-written ones).
- JSON-LD: Organization, WebSite, SoftwareApplication (Founding 50 offer at price 0) and FAQPage
  (built from the FAQ on the page, so it can't drift) on home; BreadcrumbList everywhere else.
  When the company profiles exist, build with `SAME_AS=https://www.linkedin.com/company/...,https://x.com/...`
  (set it in `deploy/vercel/build-web.sh`) to add them to the Organization.
- `/robots.txt`, `/sitemap.xml` (lastmod from git when available), `/llms.txt` and the IndexNow key
  file, all at the site root.

New public page: add it to `landing/build.mjs` (or the docs/legal `PAGES` lists); canonical,
tags, schema and sitemap entry follow automatically.

## After every production deploy

1. `curl -sI https://vault.arevei.com/robots.txt` → 200 `text/plain`;
   `curl -sI https://vault.arevei.com/does-not-exist` → 404;
   `curl -sI https://vault.arevei.com/signin | grep -i x-robots` → `noindex`.
2. `node scripts/indexnow.mjs`: pings Bing and the other IndexNow engines with every sitemap URL
   (or pass paths to ping only what changed).
3. Changed or new page: Search Console → URL Inspection → Request indexing.

## One-time setup (launch day)

- **Google Search Console**: the arevei.com Domain property (DNS-verified) covers vault.arevei.com.
  Sitemaps → submit `https://vault.arevei.com/sitemap.xml`. URL Inspection on `/welcome` → Request indexing.
- **Bing Webmaster Tools**: Import from Search Console (one click), then submit the same sitemap.
- **Rich Results Test** (search.google.com/test/rich-results) on `/welcome` and one Help page.
  The SoftwareApplication item will show a warning about missing ratings until there are real
  reviews; that is expected. Never add made-up ratings.
- **Uptime**: UptimeRobot (free), two HTTP monitors at 5-minute intervals:
  `https://vault.arevei.com/welcome` and `https://arevei-vault-api.onrender.com/healthz`.
  The API monitor also keeps the free Render service from sleeping during the day.

## Analytics

Google Tag Manager `GTM-PL2X5WDJ` runs on the public pages only, under Consent Mode: storage is
denied until the visitor accepts the cookie banner (`landing/consent.js`). Legal pages carry no tags.

### Events the site pushes to the dataLayer (`landing/gtm-init.js`)

| Event | When | Parameters |
| --- | --- | --- |
| `sign_up_click` | Any link to `/signup` | `cta_location` (section id), `cta_text`, `page_path` |
| `sign_in_click` | Any link to `/signin` | same |
| `extension_download` | The extension .zip download | `cta_location`, `page_path` |
| `extension_store_click` | Chrome Web Store / Edge Add-ons links | `store` |
| `generate_lead` | Self-hosting request form sent | `lead_type: self_host` |
| `support_request` | Support form sent | |

Completed sign-ups happen inside the app, which never loads Google's code. They are reported to X
ads by the sandboxed `signup-conversion` page. For GA4, `sign_up_click` is the conversion; compare it
with the daily sign-up count from the staff "New account created" emails.

### GTM container setup (once, in tagmanager.google.com)

1. Variables → New → Data Layer Variable for `cta_location`, `cta_text`, `lead_type`, `store`.
2. Triggers → Custom Event, one per event name above.
3. Tags → Google Analytics: GA4 Event, one per trigger, event name `{{Event}}`, with the matching
   parameters. Use the existing GA4 configuration (Google tag) as the measurement ID.
4. Preview with Tag Assistant on `https://vault.arevei.com/welcome`, accept cookies, click
   "Create your vault", and check the event arrives. Publish.
5. GA4 → Admin → Events → mark `sign_up_click` and `generate_lead` as key events.

### Microsoft Clarity (planned)

Create the project at clarity.microsoft.com, add it through GTM's Clarity tag with consent
required, and only then add `https://www.clarity.ms https://*.clarity.ms` to `script-src`,
`connect-src` and `img-src` in the `/welcome(.*)` CSP in `web/vercel.json` (and in
`landing/build.mjs`). Update the cookie-banner wording in `landing/build.mjs` to name Clarity.
Clarity must never be added to the app routes.

### UTM rules

Every link we post outside the site carries UTM tags. Lowercase, hyphens, no spaces.

| Parameter | Values |
| --- | --- |
| `utm_source` | `linkedin`, `x`, `producthunt`, `reddit`, `indiehackers`, `newsletter`, `email`, `youtube` |
| `utm_medium` | `social` (organic posts), `paid-social`, `email`, `referral`, `community` |
| `utm_campaign` | `launch-2026-12`, then `<topic>-<yyyy-mm>` |
| `utm_content` | optional: which post or creative, e.g. `founder-post-1`, `video-47s` |

Example: `https://vault.arevei.com/welcome?utm_source=linkedin&utm_medium=social&utm_campaign=launch-2026-12&utm_content=founder-post-1`

Never put UTM tags on internal links, and never point a campaign at `/signup` directly: land on
`/welcome` so the visit (and the consent banner) is recorded first.
