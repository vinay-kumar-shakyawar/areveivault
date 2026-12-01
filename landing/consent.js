// Marketing-cookie consent and the X (Twitter) conversion pixel for the landing pages.
// Kept in a file (not inline) so the CSP needs no 'unsafe-inline'. Only shipped when the build
// runs with X_PIXEL_ID set; see build.mjs.
//
// Nothing from X is requested until the visitor presses Accept. The choice is kept in the
// first-party cookie av_marketing (1 = accepted, 0 = declined) for six months. On accept, the ad
// click id from the address (?twclid=…) is kept in av_twclid so the app can hand it to the
// sandboxed sign-up conversion page (signup-conversion.html); the app itself never loads X's code.
(function () {
  var pixelId = document.currentScript.getAttribute("data-x-pixel");
  var banner = document.getElementById("consent");
  var reopen = document.getElementById("consent-open");
  if (!pixelId || !banner) return;

  var secure = location.protocol === "https:" ? "; Secure" : "";
  function setCookie(name, value, maxAge) {
    document.cookie = name + "=" + value + "; Path=/; Max-Age=" + maxAge + "; SameSite=Lax" + secure;
  }
  function choice() {
    var m = document.cookie.match(/(?:^|; )av_marketing=([01])(?:;|$)/);
    return m ? m[1] : null;
  }

  var loaded = false;
  function loadPixel() {
    if (loaded) return;
    loaded = true;
    var twclid = new URLSearchParams(location.search).get("twclid");
    if (twclid && /^[A-Za-z0-9_-]{1,256}$/.test(twclid)) setCookie("av_twclid", twclid, 2592000);
    // X's base code, unchanged apart from living in a file.
    var twq = (window.twq = function () {
      twq.exe ? twq.exe.apply(twq, arguments) : twq.queue.push(arguments);
    });
    twq.version = "1.1";
    twq.queue = [];
    var s = document.createElement("script");
    s.async = true;
    s.src = "https://static.ads-twitter.com/uwt.js";
    document.head.appendChild(s);
    twq("config", pixelId);
  }

  // Google Analytics (when the page also carries Google Tag Manager) follows the same answer
  // through Consent Mode: gtm-init.js starts it with storage denied.
  function analytics(granted) {
    if (typeof window.gtag === "function") window.gtag("consent", "update", { analytics_storage: granted ? "granted" : "denied" });
  }

  function forget() {
    // Drop the click id, the first-party cookies X's script sets and Google Analytics' cookies.
    var names = ["av_twclid", "_twclid", "_twpid", "_twsid"];
    var all = document.cookie.split("; ");
    for (var j = 0; j < all.length; j++) {
      var n = all[j].split("=")[0];
      if (n === "_ga" || n.indexOf("_ga_") === 0) names.push(n);
    }
    var parent = location.hostname.split(".").slice(-2).join(".");
    for (var i = 0; i < names.length; i++) {
      document.cookie = names[i] + "=; Path=/; Max-Age=0";
      document.cookie = names[i] + "=; Path=/; Max-Age=0; Domain=" + location.hostname;
      document.cookie = names[i] + "=; Path=/; Max-Age=0; Domain=." + parent;
    }
  }

  document.getElementById("consent-accept").addEventListener("click", function () {
    setCookie("av_marketing", "1", 15552000);
    banner.hidden = true;
    analytics(true);
    loadPixel();
  });
  document.getElementById("consent-decline").addEventListener("click", function () {
    var had = choice() === "1";
    setCookie("av_marketing", "0", 15552000);
    analytics(false);
    forget();
    banner.hidden = true;
    // X's script can't be unloaded; a reload leaves the page without it.
    if (had && loaded) location.reload();
  });
  if (reopen) {
    reopen.hidden = false;
    reopen.addEventListener("click", function () {
      banner.hidden = false;
      document.getElementById("consent-decline").focus();
    });
  }

  var c = choice();
  if (c === "1") loadPixel();
  else if (c === null) banner.hidden = false;
})();
