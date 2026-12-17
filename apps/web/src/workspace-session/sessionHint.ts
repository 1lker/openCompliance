/**
 * Whether this browser was signed in to a workspace the last time the session answered, and whether as an operator
 * (whose start page is named Home). It only picks the first paint while `/api/session` is in flight: the workspace's
 * frame with the page's skeleton for a returning member, the quiet canvas for a visitor who will meet the sign-in.
 * It is a flag, never a credential, and nothing trusts it.
 */
const KEY = "open-compliance.signed-in.v1";

export type SignedInHint = "operator" | "member";

export function rememberSignedIn(hint: SignedInHint | undefined) {
  try {
    if (hint) window.localStorage.setItem(KEY, hint);
    else window.localStorage.removeItem(KEY);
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
