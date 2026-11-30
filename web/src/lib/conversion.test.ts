import { afterEach, describe, expect, it } from "vitest";
import { reportSignupConversion } from "./conversion";

const clear = () => {
  for (const c of ["av_marketing", "av_twclid"]) document.cookie = `${c}=; Max-Age=0; Path=/`;
  document.getElementById("signup-conversion")?.remove();
};
const frame = () => document.getElementById("signup-conversion") as HTMLIFrameElement | null;

describe("reportSignupConversion", () => {
  afterEach(clear);

  it("does nothing unless the build enables it", () => {
    document.cookie = "av_marketing=1; Path=/";
    reportSignupConversion(false);
    expect(frame()).toBeNull();
  });

  it("does nothing without marketing consent", () => {
    reportSignupConversion(true);
    expect(frame()).toBeNull();
    document.cookie = "av_marketing=0; Path=/";
    reportSignupConversion(true);
    expect(frame()).toBeNull();
  });

  it("frames the conversion page once, sandboxed without same-origin access", () => {
    document.cookie = "av_marketing=1; Path=/";
    document.cookie = "av_twclid=2-abc_DEF-123; Path=/";
    reportSignupConversion(true);
    reportSignupConversion(true);
    expect(document.querySelectorAll("iframe")).toHaveLength(1);
    expect(frame()!.getAttribute("sandbox")).toBe("allow-scripts");
    expect(frame()!.getAttribute("src")).toBe("/welcome/signup-conversion.html?twclid=2-abc_DEF-123");
    expect(frame()!.hidden).toBe(true);
  });

  it("drops a click id that is not a plain token", () => {
    document.cookie = "av_marketing=1; Path=/";
    document.cookie = "av_twclid=a%26email%3Dx; Path=/";
    reportSignupConversion(true);
    expect(frame()!.getAttribute("src")).toBe("/welcome/signup-conversion.html");
  });
});
