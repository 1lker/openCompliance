import { Text } from "@astryxdesign/core/Text";
import { InlineFacts } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { Vendor, VendorStatus } from "./transport";

/** The `Person` input for a record that carries a member ID and, when known, a name. */
export function person(id: string, name: string | null) {
  return { id, displayName: name ?? "", active: true };
}

export function VendorStatusText({ status }: { status: VendorStatus }) {
  return <LifecycleText kind="vendor" state={status} />;
}

/** Next review date with the time state the server computed. */
export function ReviewDue({ vendor, prefix }: { vendor: Vendor; prefix?: string }) {
  const state = vendor.reviewState === "overdue" ? "overdue" : vendor.reviewState === "due_soon" ? "due_soon" : "none";
  return (
    <DueText date={vendor.reviewState === "not_scheduled" ? null : vendor.nextReviewOn} state={state} prefix={prefix}
      noDateText="No review date" />
  );
}

/**
 * The certificate from the latest review that recorded one, with its expiry state and, unless `showDocument` is off,
 * the cue that no document backs it. A record's summary strip shows the date alone; the review keeps the cue.
 */
export function CertificateText({ vendor, showDocument = true }: { vendor: Vendor; showDocument?: boolean }) {
  const expiresOn = vendor.certificateExpiresOn;
  if (!expiresOn) return <DueText date={null} state="none" noDateText="No certificate" />;
  const due = vendor.status === "ended"
    ? <DueText date={expiresOn} state="none" prefix={vendor.certificateState === "expired" ? "Expired" : "Valid until"} noDateText="No certificate" />
    : (() => {
      const state = vendor.certificateState === "expired" ? "expired" : vendor.certificateState === "expiring" ? "expiring" : "none";
      return <DueText date={expiresOn} state={state} prefix={state === "none" ? "Valid until" : undefined} noDateText="No certificate" />;
    })();
  if (showDocument && vendor.certificateDocumented === false) {
    return (
      <InlineFacts
        tone="body"
        items={[due, <Text key="undoc" as="span" type="supporting" color="secondary">No document</Text>]}
      />
    );
  }
  return due;
}
