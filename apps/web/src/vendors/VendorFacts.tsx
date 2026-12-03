import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { LifecycleText, type Lifecycle } from "../ui/status/LifecycleText";
import type { Vendor, VendorStatus } from "./transport";

const lifecycle: Record<VendorStatus, Lifecycle> = {
  proposed: "proposed",
  approved: "approved",
  in_use: "in_use",
  ended: "ended",
};

/** The `Person` input for a record that carries a member ID and, when known, a name. */
export function person(id: string, name: string | null) {
  return { id, displayName: name ?? "", active: true };
}

export function VendorStatusText({ status }: { status: VendorStatus }) {
  return <LifecycleText state={lifecycle[status]} />;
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
  const expiresOn = vendor.certificateExpiresOn;
  if (vendor.certificateState === "no_certificate" || !expiresOn) {
    return <Text type="body" color="secondary">No certificate</Text>;
  }
  if (vendor.certificateState === "expired") return <DueText date={expiresOn} state="expired" />;
  if (vendor.certificateState === "expiring") {
    return (
      <HStack gap={1.5} vAlign="center" className="oc-status-text">
        <Icon icon="clock" size="sm" color="secondary" />
        <Text type="body">Expires <DateText value={expiresOn} /></Text>
      </HStack>
    );
  }
  return <Text type="body">Valid until <DateText value={expiresOn} /></Text>;
}
