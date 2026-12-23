/**
 * Whether this browser was signed in to a workspace the last time the session answered, and whether as an operator
 * (whose start page is named Home). It only picks the first paint while `/api/session` is in flight: the workspace's
 * frame with the page's skeleton for a returning member, the quiet canvas for a visitor who will meet the sign-in.
 * It is a flag, never a credential, and nothing trusts it.
 */
const KEY = "open-compliance.signed-in.v1";
/** Set while the last thing this browser did with its session was to sign out on purpose. */
const SIGNED_OUT_KEY = "open-compliance.signed-out.v1";

export type SignedInHint = "operator" | "member";

export function rememberSignedIn(hint: SignedInHint | undefined) {
  try {
    if (hint) {
      window.localStorage.setItem(KEY, hint);
      window.localStorage.removeItem(SIGNED_OUT_KEY);
    } else {
      window.localStorage.removeItem(KEY);
    }
  } catch {
    // Storage is unavailable: the first paint stays the quiet canvas.
  }
}

export function signedInHint(): SignedInHint | undefined {
  try {
    const value = window.localStorage.getItem(KEY);
    return value === "operator" || value === "member" ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Tells the browser's other tabs that the member signed out on purpose, so none of them keeps what was typed. */
export function rememberSignedOut() {
  try {
    window.localStorage.setItem(SIGNED_OUT_KEY, "1");
  } catch {
    // Storage is unavailable: another tab with typed text stays hidden behind its lock instead.
  }
}

/** Whether the member signed out of this browser on purpose, here or in another tab, and nobody signed in since. */
export function signedOutOnPurpose(): boolean {
  try {
    return window.localStorage.getItem(SIGNED_OUT_KEY) !== null;
  } catch {
    return false;
  }
}
