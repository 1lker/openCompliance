import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { Actions, Facts, Region, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import {
  hasIdentifyingValues,
  intakeChannelLabel,
  isDsrClosed,
  processingRoleLabel,
  requesterTypeLabel,
} from "./format";
import { DSR_SECTION_IDS } from "./sections";
import type { DataSubjectRequestDetail } from "./types";

export type DsrDetailRequesterSectionProps = {
  request: DataSubjectRequestDetail;
  canReadRequesterDetails: boolean;
  canManage: boolean;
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
  onEditRequest,
}: DsrDetailRequesterSectionProps) {
  const { t } = useTranslation("privacy");
  const closed = isDsrClosed(request);
  const meta = request.anonymisedAt
    ? t("dsr.detailsAnonymized")
    : canReadRequesterDetails
      ? t("dsr.privacyRestricted")
      : t("dsr.pseudonymized");

  const details = !request.anonymisedAt && canReadRequesterDetails ? request.requesterDetails : undefined;

  return (
    <Region title={t("dsr.requesterVerification")} headingId={DSR_SECTION_IDS.requester} isFocusTarget meta={meta}>
      <Facts placement="page">
        <MetadataListItem label={t("dsr.requesterCategory")}>{requesterTypeLabel(request.requesterType)}</MetadataListItem>
        <MetadataListItem label={t("dsr.intakeChannel")}>{intakeChannelLabel(request.intakeChannel)}</MetadataListItem>
        <MetadataListItem label={t("dsr.processingRole")}>{processingRoleLabel(request.processingRole)}</MetadataListItem>
        {request.identityVerificationMethod && (
          <MetadataListItem label={t("dsr.verificationMethod")}>{request.identityVerificationMethod}</MetadataListItem>
        )}
        {details && hasIdentifyingValues(details) ? (
          <>
            {details.fullName && <MetadataListItem label={t("dsr.fullName")}>{details.fullName}</MetadataListItem>}
            {details.contactEmail && <MetadataListItem label={t("dsr.contactEmail")}>{details.contactEmail}</MetadataListItem>}
            {details.contactDetails && (
              <MetadataListItem label={t("dsr.contactDetails")}><WrittenText>{details.contactDetails}</WrittenText></MetadataListItem>
            )}
            {details.identifyingNotes && (
              <MetadataListItem label={t("dsr.identifyingNotes")}><WrittenText>{details.identifyingNotes}</WrittenText></MetadataListItem>
            )}
          </>
        ) : (
          <MetadataListItem label={t("dsr.restrictedDetails")}>
            <TightStack>
              <Text color="secondary">
                {request.anonymisedAt
                  ? <Trans ns="privacy" i18nKey="dsr.anonymizedOn" components={{ date: <DateText value={request.anonymisedAt} withTime /> }} />
                  : canReadRequesterDetails ? t("dsr.notRecorded") : t("dsr.restrictedDetailsHint")}
              </Text>
              {details && !closed && canManage && onEditRequest && (
                <Actions>
                  <Button label={t("dsr.addRequesterDetails")} variant="secondary" onClick={onEditRequest} />
                </Actions>
              )}
            </TightStack>
          </MetadataListItem>
        )}
      </Facts>
    </Region>
  );
}
