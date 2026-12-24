import { inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Code } from "@astryxdesign/core/Code";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { EvidenceAcceptanceText, EvidenceFile } from "../controls/ManualEvidenceDetails";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, TightStack } from "../ui/layout";
import { ReferenceText } from "../ui/ReferenceText";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";

/** Selected manual evidence in an engagement. Its download link shows only to people who reach the document library. */
export default function ManualEvidenceMetadata({ evidence, canDownload }: { evidence: ManualEvidence; canDownload: boolean }) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <ContentStack>
      <TightStack>
        <Text type="label">{evidence.title}</Text>
        <InlineFacts
          separator="space"
          items={[
            <Text key="rev" as="span" type="supporting" color="secondary">{auditT("controlEvidenceRevision", { revision: inlineCount(evidence.controlRevision) })}</Text>,
            <Text key="date" as="span" type="supporting" color="secondary">{auditT("evidenceDate")} <CalendarDate value={evidence.evidenceOn} /></Text>,
            <Text key="uploaded" as="span" type="supporting" color="secondary">{auditT("uploaded")} <CheckTimestamp value={evidence.recordedAt} /></Text>,
          ]}
        />
      </TightStack>
      <Facts placement="page">
        <MetadataListItem label={auditT("storedFile")}>
          <EvidenceFile file={evidence.document} canDownload={canDownload} />
        </MetadataListItem>
        <MetadataListItem label={auditT("custodianDocumentReference")}>
          <ReferenceText
            value={evidence.documentReference}
            plain={<Code size="inherit"><bdi>{evidence.documentReference}</bdi></Code>}
          />
        </MetadataListItem>
        {evidence.documentDigest && (
          <MetadataListItem label={auditT("fingerprint")}>
            <Identifier value={evidence.documentDigest} label={auditT("documentFingerprint")} />
          </MetadataListItem>
        )}
        <MetadataListItem label={auditT("submittedBy")}>
          <MemberPerson person={evidence.submittedBy} />
        </MetadataListItem>
        {evidence.acceptance && (
          <MetadataListItem label={auditT("review")}>
            <EvidenceAcceptanceText acceptance={evidence.acceptance} />
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );
}
