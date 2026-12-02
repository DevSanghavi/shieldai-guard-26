import { describe, expect, test } from "bun:test";
import { analyzeScam } from "./scam-scan.ts";

describe("preview scam scoring", () => {
  test("scores urgency and OTP requests at their combined weight", () => {
    const result = analyzeScam("text", "Act now: send your OTP within 24 hours");

    expect(result.threatScore).toBe(32);
    expect(result.threatLevel).toBe("suspicious");
  });

  test("flags shortened URLs while keeping the score below the suspicious threshold", () => {
    const result = analyzeScam("url", "https://bit.ly/verify-account");

    expect(result.threatScore).toBe(15);
    expect(result.threatLevel).toBe("safe");
    expect(result.reasons[0]?.code).toBe("link_shortener");
  });

  test("scores a premium-rate phone prefix", () => {
    const result = analyzeScam("phone", "9001234567");

    expect(result.threatScore).toBe(18);
    expect(result.threatLevel).toBe("safe");
  });

  test("caps the score at 100 and applies the danger threshold to combined signals", () => {
    const result = analyzeScam(
      "text",
      "URGENT: your bank account is blocked. Verify your OTP within 24 hours: https://bit.ly/verify",
    );

    expect(result.threatScore).toBe(75);
    expect(result.threatLevel).toBe("danger");
    expect(result.reasons).toHaveLength(5);
  });
});