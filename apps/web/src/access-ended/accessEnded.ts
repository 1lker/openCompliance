import { useSyncExternalStore } from "react";
import type { components } from "../generated/schema";

export type AccessEnded = components["schemas"]["AccessEnded"];

/** Error code the API answers when a reviewer's audit access has ended. */
export const ACCESS_ENDED = "access_ended";
/** Query value the sign-in redirect carries when an identity provider sign-in met ended access. */
const SIGN_IN_PARAM = "signIn";

const REASONS: ReadonlySet<unknown> = new Set<AccessEnded["reason"]>(["ended", "completed", "revoked", "removed"]);

/** What brings a reviewer's access back, by the reason it ended. */
export type AccessReturn = "extend" | "reopen" | "ask_again";

export const ACCESS_RETURN: Record<AccessEnded["reason"], AccessReturn> = {
  ended: "extend",
  completed: "reopen",
  removed: "ask_again",
  revoked: "ask_again",
};

const ASK: Record<AccessReturn, (who: string) => string> = {
  extend: (who) => `Ask ${who} to extend it.`,
  reopen: (who) => `Ask ${who} to reopen it.`,
  ask_again: (who) => `Ask ${who} if you need access again.`,
};

/** The sentence that tells a reviewer whom to ask, and for what, to get access back. */
export function accessReturnAsk({ reason, invitedByDisplayName }: AccessEnded): string {
  return ASK[ACCESS_RETURN[reason]](invitedByDisplayName ?? "the operator who invited you");
}

/** What the sign-in screen says about ended access: the engagement's details, or only that it ended. */
export type AccessEndedNotice = { accessEnded: AccessEnded | null };

let notice: AccessEndedNotice | undefined;
const listeners = new Set<() => void>();

function publish(next: AccessEndedNotice | undefined) {
  notice = next;
  listeners.forEach((listener) => listener());
}

function isAccessEnded(value: unknown): value is AccessEnded {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (record.engagementTitle === null
    || (typeof record.engagementTitle === "string" && record.engagementTitle.trim() !== ""))
    && typeof record.endedOn === "string" && /^\d{4}-\d{2}-\d{2}$/.test(record.endedOn)
    && REASONS.has(record.reason)
    && (record.invitedByDisplayName === null || typeof record.invitedByDisplayName === "string");
}

/**
 * Reads a refused session answer. When it says the reviewer's access has ended, the sign-in screen is told
 * why; any other refusal leaves it as it was.
 */
export async function noteSessionRefusal(response: Response): Promise<void> {
  if (response.status !== 401) return;
  try {
    const body: unknown = await response.json();
    if (typeof body !== "object" || body === null || (body as Record<string, unknown>).error !== ACCESS_ENDED) return;
    const details = (body as Record<string, unknown>).accessEnded;
    publish({ accessEnded: isAccessEnded(details) ? details : null });
  } catch {
    // A refusal without a JSON body carries no explanation.
  }
}

/** A successful sign-in clears the explanation. */
export function clearAccessEnded() {
  if (notice) publish(undefined);
}

function readRedirectNotice(): AccessEndedNotice | undefined {
  return new URLSearchParams(window.location.search).get(SIGN_IN_PARAM) === ACCESS_ENDED
    ? { accessEnded: null }
    : undefined;
}

export function useAccessEndedNotice(): AccessEndedNotice | undefined {
  const stored = useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => notice,
  );
  return stored ?? readRedirectNotice();
}
