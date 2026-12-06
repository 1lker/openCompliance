import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { WrittenText } from "../ui/WrittenText";
import { DsrVerificationText } from "./DsrStatus";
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
 * Requester & identity verification section.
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

  const verificationDetail = request.identityVerifiedOn
    ? <>Verified <DateText value={request.identityVerifiedOn} /></>
    : request.identityVerificationMethod ?? undefined;

  const actions = canManage && !closed ? (
    <Button label="Update verification" variant="secondary" onClick={onVerifyIdentity} />
  ) : undefined;

  return (
    <ActionRegion title="Requester and identity verification" meta={meta} actions={actions}>
      <Panel>
        <VStack gap={4}>
          <MetadataList
            orientation={narrow ? "vertical" : "horizontal"}
            columns={narrow ? undefined : "multi"}
            label={narrow ? { position: "top" } : undefined}
          >
            <MetadataListItem label="Requester reference">
              <Text type="body" className="oc-machine-text">{request.requesterRef}</Text>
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
            <MetadataListItem label="Identity verification">
              <DsrVerificationText status={request.identityVerificationStatus} detail={verificationDetail} />
            </MetadataListItem>
          </MetadataList>

          {request.identityVerificationMethod && request.identityVerifiedOn && (
            <Text type="supporting" color="secondary">
              Verification method: {request.identityVerificationMethod}
            </Text>
          )}

          <Divider />

          <VStack gap={2}>
            <Heading level={3}>Restricted identifying details</Heading>
            {request.anonymisedAt ? (
              <Text type="body" color="secondary">
                Identifying details were permanently anonymised on <DateText value={request.anonymisedAt} withTime />.
                Only the pseudonymous reference and statutory compliance log remain.
              </Text>
            ) : !canReadRequesterDetails ? (
              <Text type="body" color="secondary">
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
                    <WrittenText type="body">{request.requesterDetails.contactDetails}</WrittenText>
                  </MetadataListItem>
                )}
                {request.requesterDetails.identifyingNotes && (
                  <MetadataListItem label="Identifying notes">
                    <WrittenText type="body">{request.requesterDetails.identifyingNotes}</WrittenText>
                  </MetadataListItem>
                )}
              </MetadataList>
            ) : (
              <Text type="body" color="secondary">
                No identifying requester details recorded. Add minimal contact details via Edit request only if needed to respond.
              </Text>
            )}
          </VStack>
        </VStack>
      </Panel>
    </ActionRegion>
  );
}
