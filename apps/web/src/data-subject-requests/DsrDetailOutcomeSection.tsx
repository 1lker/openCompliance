import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Region } from "../ui/layout";
import { Person } from "../ui/Person";
import { ReferenceText } from "../ui/ReferenceText";
import { WrittenText } from "../ui/WrittenText";
import { DsrOutcomeText } from "./DsrStatus";
import { openSystemTaskCount } from "./format";
import { DSR_SECTION_IDS } from "./sections";
import type { DataSubjectRequestDetail } from "./types";

const DIGEST_LIKE = /^(sha256:|[0-9a-f]{32,})/i;

export type DsrDetailOutcomeSectionProps = {
  request: DataSubjectRequestDetail;
  canManage: boolean;
  showHeadingAction: boolean;
  onRecordResponse: () => void;
};

/**
 * Outcome & response section (unframed, aligned on the left content line): final outcome,
 * response date, permanent timeliness result, refusal reason and legal basis, and evidence reference.
 */
export function DsrDetailOutcomeSection({
  request,
  canManage,
  showHeadingAction,
  onRecordResponse,
}: DsrDetailOutcomeSectionProps) {
  const { t } = useTranslation("privacy");
  const closed = request.outcome !== null;
  const openTasks = openSystemTaskCount(request);
  const blocked = request.clockPaused || openTasks > 0;
  const meta = closed ? undefined : t("dsr.open");

  const actions = canManage && !closed && !blocked && showHeadingAction ? (
    <Button
      label={t("dsr.recordResponse")}
      variant="secondary"
      onClick={onRecordResponse}
    />
  ) : undefined;

  return (
    <Region title={t("dsr.outcomeAndResponse")} headingId={DSR_SECTION_IDS.outcome} isFocusTarget meta={meta} actions={actions}>
      {!closed || !request.outcome ? (
        <Text color="secondary">
          {request.clockPaused
            ? t("dsr.resumeBeforeResponse")
            : openTasks > 0
              ? t("dsr.closeOpenTasks", { count: openTasks, value: formatInlineCount(openTasks) })
              : t("dsr.notRecordedYet")}
        </Text>
      ) : (
        <ContentStack>
          <Facts placement="page">
            <MetadataListItem label={t("dsr.outcome")}>
              <DsrOutcomeText outcome={request.outcome} />
            </MetadataListItem>
            <MetadataListItem label={t("dsr.responseDate")}>
              {request.respondedOn ? <DateText value={request.respondedOn} /> : t("dsr.notRecorded")}
            </MetadataListItem>
            <MetadataListItem label={t("dsr.closedBy")}>
              <Person person={request.closedBy} />
            </MetadataListItem>
            <MetadataListItem label={t("dsr.evidenceReference")}>
              {request.responseEvidenceRef ? (
                DIGEST_LIKE.test(request.responseEvidenceRef) ? (
                  <Identifier value={request.responseEvidenceRef} label={t("dsr.evidenceRefLabel")} />
                ) : (
                  <ReferenceText
                    value={request.responseEvidenceRef}
                    plain={<Text>{request.responseEvidenceRef}</Text>}
                  />
                )
              ) : (
                <Text color="secondary">{t("dsr.noneRecorded")}</Text>
              )}
            </MetadataListItem>
          </Facts>

          {request.outcome === "refused" && (request.refusalReason || request.refusalLegalBasis) && (
            <Facts placement="page">
              {request.refusalLegalBasis && (
                <MetadataListItem label={t("dsr.legalBasis")}>
                  {request.refusalLegalBasis}
                </MetadataListItem>
              )}
              {request.refusalReason && (
                <MetadataListItem label={t("dsr.refusalReason")}>
                  <WrittenText>{request.refusalReason}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          )}
        </ContentStack>
      )}
    </Region>
  );
}
