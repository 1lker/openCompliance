/** Whether the server takes this as a link to where a change was approved (`apps/api/crates/core/src/validation.rs` `approval_link`). */
export function isHttpsLink(value: string, maximum: number): boolean {
  if (/\s/.test(value) || new TextEncoder().encode(value).length > maximum) return false;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.hostname !== "" && url.username === "" && url.password === "";
  } catch {
    return false;
  }
}
