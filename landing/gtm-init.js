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
