/**
 * A sign-in link carries a one-time access code after `#code=`. The fragment never reaches the
 * server, so the code stays out of request logs and `Referer` headers.
 */
const CODE = /^[0-9a-f]{64}$/;
const FRAGMENT_KEY = "code";

/** The link that signs a member in with this code, on the origin the app is served from. */
export function signInLink(code: string, origin: string = window.location.origin): string {
  return `${origin}/#${FRAGMENT_KEY}=${code}`;
}

/** The code in a location fragment such as `#code=…`, when it holds a well-formed one. */
export function codeFromFragment(hash: string, key: string = FRAGMENT_KEY): string | undefined {
  const value = new URLSearchParams(hash.replace(/^#/, "")).get(key)?.trim().toLowerCase();
  return value && CODE.test(value) ? value : undefined;
}

/** What a person typed or pasted: a bare code, or a whole sign-in link, whose code is taken. */
export function codeFromInput(value: string): string {
  const trimmed = value.trim();
  const hashAt = trimmed.indexOf("#");
  if (hashAt >= 0) return codeFromFragment(trimmed.slice(hashAt)) ?? trimmed;
  return trimmed;
}

/**
 * Reads the code of a sign-in link the page was opened with and takes it out of the address bar
 * at once, keeping the history entry's state, so the code does not linger in history or on screen.
 */
export function takeCodeFromLocation(): string | undefined {
  return takeFromLocation(FRAGMENT_KEY);
}

/**
 * Reads the code of the first-administrator setup link (`#setup=…`) the server printed, and takes
 * it out of the address bar the same way.
 */
export function takeSetupCodeFromLocation(): string | undefined {
  return takeFromLocation("setup");
}

function takeFromLocation(key: string): string | undefined {
  if (typeof window === "undefined") return undefined;
  const code = codeFromFragment(window.location.hash, key);
  if (code) {
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${window.location.search}`);
  }
  return code;
}

/** Why an identity sign-in came back to the sign-in screen without a session. */
export type SignInReturn = "not_a_member" | "invitation_invalid";

const RETURNS: Record<SignInReturn, { title: string; description: string }> = {
  not_a_member: {
    title: "Your account is not a member of this workspace",
    description: "Ask an administrator for an invitation link, then sign in from it.",
  },
  invitation_invalid: {
    title: "This invitation link no longer works",
    description: "It has expired, was already used, or a newer link replaced it. Ask an administrator for a new one.",
  },
};

/** The notice for the `signIn` reason the identity sign-in redirect carries, if it is one of these. */
export function signInReturnNotice(search: string): { title: string; description: string } | undefined {
  const reason = new URLSearchParams(search).get("signIn");
  return reason === "not_a_member" || reason === "invitation_invalid" ? RETURNS[reason] : undefined;
}
