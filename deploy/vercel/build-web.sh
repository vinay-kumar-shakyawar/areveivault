#!/usr/bin/env bash
# Vercel build step for the web app: WASM core + web bundle, plus the landing page under /welcome.
# Run from the repo root (web/vercel.json does `cd ..` first).
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

bash scripts/build-wasm.sh
# Hosted site only: after a sign-up the app frames /welcome/signup-conversion.html (X ads
# conversion, sandboxed, consent-gated; see web/src/lib/conversion.ts).
# VITE_DISABLE_UPLOADS=1: the API on Render's free plan has no lasting disk, so uploaded files
# would vanish on the next restart. Remove once attachments move to object storage.
VITE_SIGNUP_CONVERSION=1 VITE_DISABLE_UPLOADS=1 pnpm --filter web build

# The install guide's download button serves the extension zip from this site, so build and package
# it here (it reuses the WASM core built above).
pnpm --filter extension package
EXTENSION_ZIP="$(ls "$PWD"/extension/dist/arevei-vault-chrome-*.zip)"

# Landing page shares the app's origin: same-origin links, assets under /welcome/.
APP_URL=/ ASSET_BASE=/welcome/ CLEAN_URLS=1 GTM_ID=GTM-PL2X5WDJ X_PIXEL_ID=p3nyd X_SIGNUP_EVENT=tw-p3nyd-p3nyf EXTENSION_ZIP_FILE="$EXTENSION_ZIP" node landing/build.mjs
mkdir -p web/dist/welcome
cp -r landing/dist/. web/dist/welcome/
rm -f web/dist/welcome/_headers
# security.txt has to be at the site root (RFC 9116), not under /welcome.
mkdir -p web/dist/.well-known
mv web/dist/welcome/.well-known/security.txt web/dist/.well-known/security.txt
rmdir web/dist/welcome/.well-known
# Crawl files, the IndexNow key and the 404 page belong at the site root too (landing/seo.mjs).
for f in robots.txt sitemap.xml llms.txt 404.html ddc8b746fd5470d42b29db4aa820ebed.txt; do
  mv "web/dist/welcome/$f" "web/dist/$f"
done
