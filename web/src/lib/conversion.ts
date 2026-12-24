/**
 * Ad-conversion reporting for the hosted site (X/Twitter ads). Off unless the build sets
 * VITE_SIGNUP_CONVERSION=1 (deploy/vercel/build-web.sh); self-hosted builds never run it.
 *
 * The app never loads third-party code. After a successful sign-up it shows
 * /welcome/signup-conversion.html in a sandboxed iframe: `sandbox="allow-scripts"` without
 * allow-same-origin gives that page an opaque origin, so the ad script inside it cannot reach this
 * document, its storage, its cookies or the API. The only thing passed in is the ad click id the
 * landing page stored (av_twclid), and only for visitors who accepted marketing cookies there
 * (av_marketing=1). No email, password or vault data goes anywhere near it.
 */

// Extension-less: the host serves pages with cleanUrls, and the frame's headers are keyed on this path.
const FRAME_URL = "/welcome/signup-conversion";
const FRAME_ID = "signup-conversion";

function cookie(name: string): string | null {
  const m = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return m ? m[1] : null;
}

/** Call once, right after the server confirms the new account. Never throws. */
export function reportSignupConversion(enabled: boolean = import.meta.env.VITE_SIGNUP_CONVERSION === "1"): void {
  try {
    if (!enabled || cookie("av_marketing") !== "1" || document.getElementById(FRAME_ID)) return;
    const twclid = cookie("av_twclid");
    const frame = document.createElement("iframe");
    frame.id = FRAME_ID;
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    frame.hidden = true;
    frame.src = twclid && /^[A-Za-z0-9_-]{1,256}$/.test(twclid) ? `${FRAME_URL}?twclid=${twclid}` : FRAME_URL;
    document.body.appendChild(frame);
    // Long enough for the event to be sent; the frame has no other purpose.
    setTimeout(() => frame.remove(), 60_000);
  } catch {
    // Reporting a conversion must never get in the way of a sign-up.
  }
}
