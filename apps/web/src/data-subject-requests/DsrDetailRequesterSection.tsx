import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Facts, MachineText, Region, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import {
  hasIdentifyingValues,
  intakeChannelLabel,
  isDsrClosed,
  processingRoleLabel,
  requesterTypeLabel,
} from "./format";
import type { DataSubjectRequestDetail } from "./types";

export type DsrDetailRequesterSectionProps = {
  request: DataSubjectRequestDetail;
  canReadRequesterDetails: boolean;
  canManage: boolean;
  onVerifyIdentity: () => void;
  onEditRequest?: () => void;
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
  onVerifyIdentity,
  onEditRequest,
}: DsrDetailRequesterSectionProps) {
  const closed = isDsrClosed(request);
  const meta = request.anonymisedAt
    ? "Identifying details anonymized"
    : canReadRequesterDetails
      ? "Privacy-restricted details"
      : "Pseudonymized view";

  const actions = canManage && !closed ? (
    <Button label="Update verification" variant="secondary" onClick={onVerifyIdentity} />
  ) : undefined;

  return (
    <Region title="Requester and identity verification" meta={meta} actions={actions}>
      <ContentStack>
        <Facts placement="page">
          <MetadataListItem label="Requester reference">
            <MachineText>{request.requesterRef}</MachineText>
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
        </Facts>

        <TightStack>
          <Heading level={3}>Restricted identifying details</Heading>
          {request.anonymisedAt ? (
            <Text color="secondary">
              Identifying details were permanently anonymized on <DateText value={request.anonymisedAt} withTime />.
              Only the pseudonymous reference and statutory compliance log remain.
            </Text>
          ) : !canReadRequesterDetails ? (
            <Text color="secondary">
              Restricted to workspace members with privacy access. Your role can view the pseudonymous reference,
              status, and deadline record only.
            </Text>
          ) : hasIdentifyingValues(request.requesterDetails) ? (
            <Facts placement="page">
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
            </Facts>
          ) : (
            <ContentStack>
              <Text color="secondary">
                No identifying requester details recorded.
              </Text>
              {!closed && canManage && onEditRequest && (
                <Actions>
                  <Button label="Add requester details" variant="secondary" onClick={onEditRequest} />
                </Actions>
              )}
            </ContentStack>
          )}
        </TightStack>
      </ContentStack>
    </Region>
  );
}
