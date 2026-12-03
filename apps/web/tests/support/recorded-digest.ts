import type { Locator } from "@playwright/test";

/** A checksum is middle-truncated on screen; its full recorded value is the element title. */
export const recordedDigest = (scope: Locator, digest: string) => scope.locator(`[title="${digest}"]`).first();
