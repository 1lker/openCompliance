/**
 * Mail services anyone can sign up to: never an organisation's own domain. The API keeps the same list
 * (`PUBLIC_MAIL_DOMAINS` in `apps/api/crates/audit/src/trust_center/extras.rs`).
 */
export const PUBLIC_MAIL_DOMAINS: ReadonlySet<string> = new Set([
  "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
  "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "pm.me", "gmx.com",
  "gmx.net", "mail.com", "yandex.com", "yandex.ru", "zoho.com", "fastmail.com", "hey.com", "qq.com",
  "163.com",
]);
