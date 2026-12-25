import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, RecordText, RecordTexts, Region } from "../ui/layout";
import { Person } from "../ui/Person";
import { ReferenceText } from "../ui/ReferenceText";
import { WrittenText } from "../ui/WrittenText";
import { DsrOutcomeText } from "./DsrStatus";
import { DSR_SECTION_IDS } from "./sections";
import type { DataSubjectRequestDetail, DsrOutcome } from "./types";

const DIGEST_LIKE = /^(sha256:|[0-9a-f]{32,})/i;

/** How a closed request was answered: its outcome, the day, who closed it, the evidence, and why it was refused. */
export function DsrDetailOutcomeSection({ request, outcome }: { request: DataSubjectRequestDetail; outcome: DsrOutcome }) {
  const { t } = useTranslation("privacy");
  return (
    <Region title={t("dsr.outcomeAndResponse")} headingId={DSR_SECTION_IDS.outcome} isFocusTarget>
      <ContentStack>
      <RecordTexts>
        <RecordText label={t("dsr.outcome")}>
          <DsrOutcomeText outcome={outcome} />
        </RecordText>
        <RecordText label={t("dsr.responseDate")}>
          {request.respondedOn ? <DateText value={request.respondedOn} /> : t("dsr.notRecorded")}
        </RecordText>
        <RecordText label={t("dsr.closedBy")}>
          <Person person={request.closedBy} />
        </RecordText>
        <RecordText label={t("dsr.evidenceReference")}>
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
        </RecordText>
      </RecordTexts>

      {outcome === "refused" && (request.refusalReason || request.refusalLegalBasis) && (
        <RecordTexts>
          {request.refusalLegalBasis && (
            <RecordText label={t("dsr.legalBasis")}>
              {request.refusalLegalBasis}
            </RecordText>
          )}
          {request.refusalReason && (
            <RecordText label={t("dsr.refusalReason")}>
              <WrittenText>{request.refusalReason}</WrittenText>
            </RecordText>
          )}
        </RecordTexts>
      )}
      </ContentStack>
    </Region>
  );
}
