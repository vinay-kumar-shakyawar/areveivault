# Landing page

The static marketing page for Arevei Vault, positioned for solo founders. The copy comes from the "Arevei Vault — Landing Page Copy (Solo Founders)" doc.

- The page itself uses no JavaScript. By default it ships under `default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:`, plus `form-action` for the one form below.
- Google Tag Manager is opt-in: build with `GTM_ID=GTM-XXXXXXX` and every page loads `gtm-init.js` and the container, and the CSP also admits `www.googletagmanager.com` scripts and Google Analytics requests (no inline script). It is set in `deploy/vercel/build-web.sh` for the `/welcome` copy on `vault.arevei.com` and in `landing/vercel.json` for the standalone project. On `/welcome` the tag runs on the vault's origin, so treat edit access to the GTM container like deploy access: the CSP allows only Google hosts and no inline script, so do not add Custom HTML tags.
- The X (Twitter) ads pixel is opt-in too: build with `X_PIXEL_ID=p3nyd` and every page gets a marketing-cookie banner (`consent.js`). Nothing is requested from X until the visitor presses Accept; the choice is kept in the `av_marketing` cookie, and "Cookie settings" at the foot of each page reopens the banner. Google Tag Manager loads either way, but in Consent Mode: `gtm-init.js` starts with all storage denied, so Google Analytics sets no cookies until the visitor accepts on the same banner (and its cookies are removed on decline).
- Sign-up conversions: with `X_SIGNUP_EVENT=tw-p3nyd-p3nyf` the build adds `signup-conversion.html`. The web app (built with `VITE_SIGNUP_CONVERSION=1`) shows that page in a sandboxed iframe once, right after a sign-up succeeds, for visitors who accepted. The app never loads X's script itself, and the event has no parameters. The headers this page needs are in `web/csp.txt` and `web/vercel.json`. Browsers without `Cross-Origin-Embedder-Policy: credentialless` (Safari) block the frame, so those sign-ups are not reported.
- Colors come from `packages/ui/src/tokens.css`, the same tokens as the app. Dark by default, and it follows the system light/dark setting.
- Fonts are self-hosted from the web app's `@fontsource` packages, so run `pnpm install` first.

```bash
node landing/build.mjs            # → landing/dist (deploy this folder to any static host)
node landing/build.mjs --serve    # preview on http://127.0.0.1:4173
APP_URL=https://vault.arevei.com EDGE_EXTENSION_URL=https://microsoftedge.microsoft.com/addons/detail/… node landing/build.mjs
```

## Help Center

The public user documentation lives in `landing/docs/` and is built to `dist/docs/` (on the hosted site: `vault.arevei.com/welcome/docs/`, with `/help` and `/docs` redirecting there). It is static HTML with no JavaScript.

- Each page is an HTML fragment, `docs/<slug>.html`, holding the article body. `docs/build-docs.mjs` adds the head, top bar, topic list and previous/next links, and builds the index page.
- To add a page, write the fragment and add it to `PAGES` in `docs/build-docs.mjs`, in reading order.
- The pages quote button and field labels from the app. When a screen changes, update the page that describes it.
- Set `SUPPORT_EMAIL` at build time to show a contact line at the foot of every page.

## Self-hosting request form

The "Talk to us" section is a plain HTML form (no JavaScript) that posts to `APP_URL/api/v1/contact/self-host`. The API stores the request in the `selfhost_requests` table and redirects the visitor to `thanks.html`, or to `request-failed.html` if the input was invalid or rate-limited. The API finds those pages through its `LANDING_URL` setting, which defaults to `PUBLIC_ORIGIN/welcome` (the single-domain setup). Set it on the API if the landing page lives anywhere else.

When the API has SMTP configured (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `SMTP_FROM_NAME`), each request is also emailed to `CONTACT_NOTIFY_TO` with `CONTACT_NOTIFY_CC` copied, and Reply-To set to the visitor so a reply goes straight to them. A failed email is logged and doesn't lose the request: the table is the record. To list them in the database:

```sql
SELECT to_timestamp(created_at) AS received, name, email, company, team_size, hosting, message
FROM selfhost_requests WHERE handled_at IS NULL ORDER BY created_at DESC;
```

## Installing the extension

A web page can't install a browser extension by itself: every browser requires the user to confirm on a store listing, or to load the files by hand. The page offers both.

- **Store buttons.** Set `EDGE_EXTENSION_URL` to the Edge Add-ons listing for an "Add to Edge" button, and `EXTENSION_URL` to the Chrome Web Store listing for "Add to Chrome". Each button is left out of the build while its variable is unset.
- **Install from GitHub.** `install-extension.html` is a five-step guide for loading the extension unpacked in Edge, Chrome or Brave. It is always built, and the landing page links to it from the setup steps and the footer. Its download button serves `arevei-vault-extension.zip` from the site itself: the Vercel web build (`deploy/vercel/build-web.sh`) packages the extension and passes the zip as `EXTENSION_ZIP_FILE`, so the file is at `/welcome/arevei-vault-extension.zip` and always matches the deployed commit. A standalone landing build links to the same file on `SITE_URL`. Set `EXTENSION_ZIP_URL` to point the button somewhere else.

Publishing the extension is described in [extension/README.md](../extension/README.md).

`dist/_headers` carries the security headers in the Netlify/Cloudflare Pages format. On other hosts, set the same headers yourself.

## Before launch

- Push a `v*` tag so the GitHub release exists before the install guide goes live, then publish to Edge Add-ons and set `EDGE_EXTENSION_URL`.
- Set `SMTP_PASS` on the API and submit the form once to confirm the notification email arrives.
- "Create your vault" links to `APP_URL/signup`. That only works for new founders once the hosted instance allows self-serve sign-up (`ALLOW_SIGNUP=true`).
- Add Privacy and Terms pages and link them in the footer.
- Work through the "Claims to verify before publishing" checklist in the copy doc (no audit claim, extension store links, the 10-minute setup claim).
- Company and legal pages live in `legal/` (Privacy, Terms, Sub-processors, Security, About, Contact) and are built by `legal/build-legal.mjs` the same way as the Help Center. They ship no analytics tags. Set `COMPANY_LEGAL_NAME`, `COMPANY_ADDRESS` and `GRIEVANCE_OFFICER` at build time; change `UPDATED` in `build-legal.mjs` whenever the wording changes. The build also writes `.well-known/security.txt`. Short links (`/privacy`, `/terms`, `/security`, `/about`, `/contact`, `/subprocessors`) are redirects in the two `vercel.json` files.
