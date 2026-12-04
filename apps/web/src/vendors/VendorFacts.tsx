import { Person } from "../ui/Person";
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

export function VendorOwner({ vendor }: { vendor: Vendor }) {
  return (
    <Person person={{ id: vendor.ownerMemberId, displayName: vendor.ownerName ?? "", active: true }} />
  );
}

/** Next review date with the time state the server computed. */
export function ReviewDue({ vendor, prefix }: { vendor: Vendor; prefix?: string }) {
  const state = vendor.reviewState === "overdue" ? "overdue" : vendor.reviewState === "due_soon" ? "due_soon" : "none";
  return (
    <DueText date={vendor.reviewState === "not_scheduled" ? null : vendor.nextReviewOn} state={state} prefix={prefix}
      noDateText="No review date" />
  );
}

/** The certificate from the latest review that recorded one, with its expiry state. */
export function CertificateText({ vendor }: { vendor: Vendor }) {
  const expiresOn = vendor.certificateState === "no_certificate" ? null : vendor.certificateExpiresOn;
  const state = vendor.certificateState === "expired" ? "expired" : vendor.certificateState === "expiring" ? "expiring" : "none";
  return <DueText date={expiresOn} state={state} prefix={state === "none" ? "Valid until" : undefined} noDateText="No certificate" />;
}
