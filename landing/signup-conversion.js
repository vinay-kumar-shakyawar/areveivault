// Reports one X (Twitter) sign-up conversion. Runs only inside signup-conversion.html, which the
// app opens in a sandboxed iframe after a successful sign-up, and only for visitors who accepted
// marketing cookies. The event carries no parameters: no email, password or vault data.
(function () {
  var el = document.currentScript;
  var pixelId = el.getAttribute("data-x-pixel");
  var eventId = el.getAttribute("data-x-event");
  if (!pixelId || !eventId) return;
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
  twq("event", eventId, {});
})();
