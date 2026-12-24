// Google Tag Manager bootstrap. Kept in a file (not inline) so the CSP needs no 'unsafe-inline'.
// Only shipped when the build runs with GTM_ID set; see build.mjs.
window.dataLayer = window.dataLayer || [];
function gtag(){dataLayer.push(arguments);}
// Consent Mode: Google's tags start with every kind of storage denied, so no analytics or ad
// cookie is set before the visitor has answered the cookie banner (consent.js). The ad signals
// stay denied always: we run no Google ads. A visitor who accepted earlier (av_marketing=1) gets
// analytics storage back before the container loads.
gtag('consent', 'default', { ad_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied', analytics_storage: 'denied' });
if (/(?:^|; )av_marketing=1(?:;|$)/.test(document.cookie)) gtag('consent', 'update', { analytics_storage: 'granted' });
gtag('js', new Date());
// The container's Page View triggers wait for this event.
dataLayer.push({ 'gtm.start': new Date().getTime(), event: 'gtm.js' });

// Named events for the actions that matter, so GA4 conversions are set up in the container by
// event name instead of fragile click selectors (see docs/analytics.md). They carry no personal
// data: only which button and where on the page. Consent Mode above decides what Google keeps.
(function () {
  function where(el) {
    var s = el.closest("section[id], header, footer, nav");
    return s ? s.id || s.tagName.toLowerCase() : "page";
  }
  function push(event, el, extra) {
    var d = { event: event, cta_location: where(el), page_path: location.pathname };
    for (var k in extra || {}) d[k] = extra[k];
    window.dataLayer.push(d);
  }
  document.addEventListener("click", function (e) {
    var a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a) return;
    var url;
    try { url = new URL(a.getAttribute("href"), location.href); } catch (_) { return; }
    var text = (a.textContent || "").trim().slice(0, 60);
    if (url.origin === location.origin && url.pathname === "/signup") push("sign_up_click", a, { cta_text: text });
    else if (url.origin === location.origin && url.pathname === "/signin") push("sign_in_click", a, { cta_text: text });
    else if (/\.zip$/.test(url.pathname) || a.hasAttribute("download")) push("extension_download", a);
    else if (/chromewebstore\.google\.com|microsoftedge\.microsoft\.com/.test(url.hostname)) push("extension_store_click", a, { store: url.hostname });
  }, true);
  document.addEventListener("submit", function (e) {
    var f = e.target;
    var action = (f.getAttribute && f.getAttribute("action")) || "";
    if (/contact\/self-host/.test(action)) push("generate_lead", f, { lead_type: "self_host" });
    else if (/contact\/support/.test(action)) push("support_request", f);
  }, true);
})();
