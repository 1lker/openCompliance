import { formatInlineCount, translate } from "./labels";

/** How the API names what changed in a vendor's public signals, and the text that says so. */
const SUMMARIES: Record<string, string> = {
  "New breach notice on Have I Been Pwned": "signalChanges.breachSummary",
  "Website certificate expired": "signalChanges.kind.certificate_expired",
  "Website TLS no longer met": "signalChanges.kind.tls_lost",
  "SPF or DMARC test no longer passes": "signalChanges.kind.email_lost",
  "security.txt no longer met": "signalChanges.kind.security_txt_lost",
  "Security page not found": "signalChanges.kind.security_page_gone",
};

/** The API's summary in the reader's language; a text this version does not know stays as sent. */
export function vendorSignalSummary(text: string): string {
  const key = SUMMARIES[text];
  if (key) return translate(key);
  const many = Number(/^(\d+) public signals changed$/.exec(text)?.[1] ?? 0);
  return many ? translate("signalChanges.many", { count: many, value: formatInlineCount(many) }) : text;
}
