/** White space, control and invisible formatting characters: a text with one is not a plain web address. */
const NOT_IN_A_WEB_ADDRESS = /[\s\p{C}]/u;

/**
 * The address to open for a reference a person typed, when the whole text is one web address: http or https,
 * without a user name or password. Anything else stays text.
 */
export function webAddressHref(reference: string): string | undefined {
  const text = reference.trim();
  if (NOT_IN_A_WEB_ADDRESS.test(text) || !/^https?:\/\//i.test(text)) return undefined;
  try {
    const address = new URL(text);
    return address.username === "" && address.password === "" ? address.href : undefined;
  } catch {
    return undefined;
  }
}
