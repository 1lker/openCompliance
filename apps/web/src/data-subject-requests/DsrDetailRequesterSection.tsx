import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Facts, Region, TightStack } from "../ui/layout";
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

  return (
    <Region title={t("dsr.requesterVerification")} headingId={DSR_SECTION_IDS.requester} isFocusTarget meta={meta}>
      <ContentStack>
        <Facts placement="page">
          <MetadataListItem label={t("dsr.requesterCategory")}>
            {requesterTypeLabel(request.requesterType)}
          </MetadataListItem>
          <MetadataListItem label={t("dsr.intakeChannel")}>
            {intakeChannelLabel(request.intakeChannel)}
          </MetadataListItem>
          <MetadataListItem label={t("dsr.processingRole")}>
            {processingRoleLabel(request.processingRole)}
          </MetadataListItem>
          {request.identityVerificationMethod && (
            <MetadataListItem label={t("dsr.verificationMethod")}>
              {request.identityVerificationMethod}
            </MetadataListItem>
          )}
        </Facts>

        <TightStack>
          <Heading level={3}>{t("dsr.restrictedDetails")}</Heading>
          {request.anonymisedAt ? (
            <Text color="secondary">
              <Trans ns="privacy" i18nKey="dsr.anonymizedOn" components={{ date: <DateText value={request.anonymisedAt} withTime /> }} />
            </Text>
          ) : !canReadRequesterDetails ? (
            <Text color="secondary">
              {t("dsr.restrictedDetailsHint")}
            </Text>
          ) : hasIdentifyingValues(request.requesterDetails) ? (
            <Facts placement="page">
              {request.requesterDetails.fullName && (
                <MetadataListItem label={t("dsr.fullName")}>
                  {request.requesterDetails.fullName}
                </MetadataListItem>
              )}
              {request.requesterDetails.contactEmail && (
                <MetadataListItem label={t("dsr.contactEmail")}>
                  {request.requesterDetails.contactEmail}
                </MetadataListItem>
              )}
              {request.requesterDetails.contactDetails && (
                <MetadataListItem label={t("dsr.contactDetails")}>
                  <WrittenText>{request.requesterDetails.contactDetails}</WrittenText>
                </MetadataListItem>
              )}
              {request.requesterDetails.identifyingNotes && (
                <MetadataListItem label={t("dsr.identifyingNotes")}>
                  <WrittenText>{request.requesterDetails.identifyingNotes}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          ) : (
            <ContentStack>
              <Text color="secondary">
                {t("dsr.noRequesterDetails")}
              </Text>
              {!closed && canManage && onEditRequest && (
                <Actions>
                  <Button label={t("dsr.addRequesterDetails")} variant="secondary" onClick={onEditRequest} />
                </Actions>
              )}
            </ContentStack>
          )}
        </TightStack>
      </ContentStack>
    </Region>
  );
}
