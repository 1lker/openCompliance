import { translate } from "../i18n/activity-tokens";
/** Audit reviewer reads of a vendor; the event's audit item is the vendor ID. */
export const vendorReadEventLabels = new Map([
  ["audit_vendor_read", () => translate("events.audit_vendor_read")],
  ["audit_vendor_revisions_read", () => translate("events.audit_vendor_revisions_read")],
  ["audit_vendor_comments_read", () => translate("events.audit_vendor_comments_read")],
]);
