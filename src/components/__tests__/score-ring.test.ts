import { describe, expect, it } from "vitest";
import { computeAnimatedScore } from "@/components/ScoreRing";

describe("ScoreRing count-up progress clamping", () => {
  it("clamps negative elapsed time to 0 and never produces a negative score", () => {
    expect(computeAnimatedScore(85, -25, 380)).toBe(0);
    expect(computeAnimatedScore(100, -1, 380)).toBe(0);
  });

  it("interpolates smoothly from 0 to targetScore and clamps at targetScore", () => {
    expect(computeAnimatedScore(85, 0, 380)).toBe(0);
    const mid = computeAnimatedScore(85, 190, 380);
    expect(mid).toBeGreaterThan(0);
    expect(mid).toBeLessThan(85);
    expect(computeAnimatedScore(85, 380, 380)).toBe(85);
    expect(computeAnimatedScore(85, 999, 380)).toBe(85);
  });
});
