import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { WrittenText } from "../ui/WrittenText";
import { intakeChannelLabel, isDsrClosed, processingRoleLabel, requesterTypeLabel } from "./format";
import type { DataSubjectRequestDetail, DsrRequesterDetails } from "./types";

function hasIdentifyingValues(details: DsrRequesterDetails | null | undefined): details is DsrRequesterDetails {
  if (!details) return false;
  return Boolean(
    details.fullName?.trim()
    || details.contactEmail?.trim()
    || details.contactDetails?.trim()
    || details.identifyingNotes?.trim(),
  );
}

export type DsrDetailRequesterSectionProps = {
  request: DataSubjectRequestDetail;
  canReadRequesterDetails: boolean;
  canManage: boolean;
  narrow: boolean;
  onVerifyIdentity: () => void;
};

/**
 * Requester & identity verification section (unframed, aligned on the left content line).
 * Always shows the pseudonymous requester reference and intake metadata.
 * Renders identifying requester details ONLY when the API grants privacy access and returns them.
 */
export function DsrDetailRequesterSection({
  request,
  canReadRequesterDetails,
  canManage,
  narrow,
  onVerifyIdentity,
}: DsrDetailRequesterSectionProps) {
  const closed = isDsrClosed(request);
  const meta = request.anonymisedAt
    ? "Identifying details anonymised"
    : canReadRequesterDetails
      ? "Privacy-restricted details"
      : "Pseudonymised view";

  const actions = canManage && !closed ? (
    <Button label="Update verification" variant="secondary" onClick={onVerifyIdentity} />
  ) : undefined;

  return (
    <ActionRegion title="Requester and identity verification" meta={meta} actions={actions}>
      <VStack gap={4}>
        <MetadataList
          columns="multi"
          orientation={narrow ? "vertical" : "horizontal"}
          label={{ position: "top" }}
        >
          <MetadataListItem label="Requester reference">
            <Text className="oc-machine-text">{request.requesterRef}</Text>
          </MetadataListItem>
          <MetadataListItem label="Requester category">
            {requesterTypeLabel(request.requesterType)}
          </MetadataListItem>
          <MetadataListItem label="Intake channel">
            {intakeChannelLabel(request.intakeChannel)}
          </MetadataListItem>
          <MetadataListItem label="Processing role">
            {processingRoleLabel(request.processingRole)}
          </MetadataListItem>
          {request.identityVerificationMethod && (
            <MetadataListItem label="Verification method">
              {request.identityVerificationMethod}
            </MetadataListItem>
          )}
        </MetadataList>

        <VStack gap={2}>
          <Heading level={3}>Restricted identifying details</Heading>
          {request.anonymisedAt ? (
            <Text color="secondary">
              Identifying details were permanently anonymised on <DateText value={request.anonymisedAt} withTime />.
              Only the pseudonymous reference and statutory compliance log remain.
            </Text>
          ) : !canReadRequesterDetails ? (
            <Text color="secondary">
              Restricted to workspace members with privacy access. Your role can view the pseudonymous reference,
              status, and deadline record only.
            </Text>
          ) : hasIdentifyingValues(request.requesterDetails) ? (
            <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
              {request.requesterDetails.fullName && (
                <MetadataListItem label="Full name">
                  {request.requesterDetails.fullName}
                </MetadataListItem>
              )}
              {request.requesterDetails.contactEmail && (
                <MetadataListItem label="Contact email">
                  {request.requesterDetails.contactEmail}
                </MetadataListItem>
              )}
              {request.requesterDetails.contactDetails && (
                <MetadataListItem label="Contact details">
                  <WrittenText>{request.requesterDetails.contactDetails}</WrittenText>
                </MetadataListItem>
              )}
              {request.requesterDetails.identifyingNotes && (
                <MetadataListItem label="Identifying notes">
                  <WrittenText>{request.requesterDetails.identifyingNotes}</WrittenText>
                </MetadataListItem>
              )}
            </MetadataList>
          ) : (
            <Text color="secondary">
              No identifying requester details recorded. Add minimal contact details via Edit request only if needed to respond.
            </Text>
          )}
        </VStack>
      </VStack>
    </ActionRegion>
  );
}
