#!/usr/bin/env node
// Tells Bing, Yandex, Seznam and Naver (IndexNow) which public pages changed, so they recrawl
// them within hours instead of weeks. Run after a production deploy:
//   node scripts/indexnow.mjs                 every URL in the live sitemap
//   node scripts/indexnow.mjs /welcome /welcome/docs/items   only these paths
// The key file must already be live at https://vault.arevei.com/<key>.txt (landing/seo.mjs
// writes it and deploy/vercel/build-web.sh puts it at the site root). Google does not use
// IndexNow: submit the sitemap in Search Console instead.

import { INDEXNOW_KEY } from "../landing/seo.mjs";

const HOST = "vault.arevei.com";
const origin = `https://${HOST}`;

const keyRes = await fetch(`${origin}/${INDEXNOW_KEY}.txt`);
if (!keyRes.ok || (await keyRes.text()).trim() !== INDEXNOW_KEY) {
  console.error(`The key file ${origin}/${INDEXNOW_KEY}.txt is not live yet; deploy first.`);
  process.exit(1);
}

let urls = process.argv.slice(2).map((p) => new URL(p, origin).href);
if (!urls.length) {
  const xml = await (await fetch(`${origin}/sitemap.xml`)).text();
  urls = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
}
if (!urls.length) {
  console.error("No URLs to submit.");
  process.exit(1);
}

const res = await fetch("https://api.indexnow.org/indexnow", {
  method: "POST",
  headers: { "Content-Type": "application/json; charset=utf-8" },
  body: JSON.stringify({ host: HOST, key: INDEXNOW_KEY, keyLocation: `${origin}/${INDEXNOW_KEY}.txt`, urlList: urls }),
});
// 200 = accepted, 202 = accepted, key check pending. Anything else is an error.
console.log(`IndexNow: HTTP ${res.status} for ${urls.length} URL(s)`);
if (res.status !== 200 && res.status !== 202) {
  console.error(await res.text());
  process.exit(1);
}
