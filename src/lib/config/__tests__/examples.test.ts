import { describe, expect, it } from "vitest";
import { applyTldSuffix, QUICK_TLD_SUFFIXES } from "@/lib/config/examples";

describe("quick TLD suffix helper", () => {
  it("exposes the four requested TLD suffixes", () => {
    expect(QUICK_TLD_SUFFIXES).toEqual([".com", ".id", ".my.id", ".biz.id"]);
  });

  it("appends a suffix to a bare label", () => {
    expect(applyTldSuffix("namasitus", ".my.id")).toBe("namasitus.my.id");
    expect(applyTldSuffix("tokoku", ".biz.id")).toBe("tokoku.biz.id");
  });

  it("replaces tokoku.my.id with .com and other single or compound TLDs", () => {
    expect(applyTldSuffix("tokoku.my.id", ".com")).toBe("tokoku.com");
    expect(applyTldSuffix("namasitus.com", ".my.id")).toBe("namasitus.my.id");
    expect(applyTldSuffix("tokoku.biz.id", ".id")).toBe("tokoku.id");
  });

  it("preserves scheme, port, path, and query string when replacing TLD", () => {
    expect(applyTldSuffix("https://tokoku.my.id:8443/checkout?step=2", ".com")).toBe(
      "https://tokoku.com:8443/checkout?step=2"
    );
    expect(applyTldSuffix("http://sub.namasitus.co.id:3000/login", ".id")).toBe(
      "http://sub.namasitus.id:3000/login"
    );
  });

  it("leaves the input empty when the input is empty or whitespace", () => {
    expect(applyTldSuffix("", ".com")).toBe("");
    expect(applyTldSuffix("   ", ".my.id")).toBe("");
  });
});
