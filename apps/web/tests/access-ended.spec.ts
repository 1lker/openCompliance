import { expect, test } from "@playwright/test";
import { ACCESS_RETURN, accessReturnAsk } from "../src/access-ended/accessEnded";
import type { AccessEnded } from "../src/access-ended/accessEnded";

const ended = (reason: AccessEnded["reason"], invitedByDisplayName: string | null = "Ilker Yoru"): AccessEnded => ({
  reason, invitedByDisplayName, engagementTitle: null, endedOn: "2027-03-31",
});

test.describe("what brings a reviewer's access back", () => {
  test("is chosen by the reason access ended", () => {
    expect(ACCESS_RETURN).toEqual({
      ended: "extend",
      completed: "reopen",
      removed: "ask_again",
      revoked: "ask_again",
    });
  });

  test("is told to the reviewer per action, naming who to ask", () => {
    const [extend, reopen, askAgain] = (["ended", "completed", "removed"] as const).map((reason) => accessReturnAsk(ended(reason)));
    expect(new Set([extend, reopen, askAgain]).size).toBe(3);
    expect(accessReturnAsk(ended("revoked"))).toBe(askAgain);
    for (const sentence of [extend, reopen, askAgain]) expect(sentence).toContain("Ilker Yoru");
  });

  test("still differs by action when the inviter is not known", () => {
    const sentences = (["ended", "completed", "removed"] as const).map((reason) => accessReturnAsk(ended(reason, null)));
    expect(new Set(sentences).size).toBe(3);
  });
});
