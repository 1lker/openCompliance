/** Audit reviewer reads of a vendor; the event's audit item is the vendor ID. */
export const vendorReadEventLabels = new Map([
  ["audit_vendor_read", "Vendor viewed"],
  ["audit_vendor_revisions_read", "Vendor history viewed"],
  ["audit_vendor_comments_read", "Vendor comments viewed"],
]);
