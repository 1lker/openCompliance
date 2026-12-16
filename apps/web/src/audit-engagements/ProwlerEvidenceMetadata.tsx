import { useTranslation } from "react-i18next";
import { Code } from "@astryxdesign/core/Code";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check } from "../api";
import {
  parsePinnedProwlerCheck,
  type ParsedPinnedProwlerCheck,
  type ProwlerEvidence,
} from "../controls/prowlerEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { prowlerScanRecordHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, MachineText, TightStack } from "../ui/layout";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { PeriodAnswerText } from "./EngagementStates";
import type { RecordPeriod } from "./types";
import { TextLink } from "../ui/layout/TextLink";

export { parsePinnedProwlerCheck, type ParsedPinnedProwlerCheck };

export function PinnedProwlerCheckMetadata({
  check,
  scanId,
}: {
  check: Check;
  /** Operator-only scan link ID when resolved from workspace scans; always omitted for reviewers. */
  scanId?: string;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const parsed = parsePinnedProwlerCheck(check);

  return (
    <TightStack>
      <InlineFacts
        items={[
          parsed.prowlerCheckId ? (
            <MachineText type="supporting">
              <bdi>
                <BreakAtSeparators value={parsed.prowlerCheckId} />
              </bdi>
            </MachineText>
          ) : (
            parsed.scannerVersion ? `Prowler ${parsed.scannerVersion}` : auditT("prowlerScan")
          ),
          <>{auditT("observed")} <CheckTimestamp value={parsed.checkedAt} /></>,
          scanId ? (
            <TextLink href={prowlerScanRecordHref(scanId)}>{auditT("scan")}{scanId}
            </TextLink>
          ) : (
            parsed.region
          ),
        ]}
      />
      <InlineFacts
        items={[
          <MachineText type="supporting" color="secondary">
            <bdi>
              <BreakAtSeparators value={parsed.resourceId} />
            </bdi>
          </MachineText>,
          parsed.suppressionNote ?? (parsed.scannerSuppressed ? auditT("mutedInScanner") : undefined),
        ]}
      />
    </TightStack>
  );
}

export default function ProwlerEvidenceMetadata({
  controlId,
  controlTitle,
  evidence,
  periodAnswer,
  periodFailed = false,
  showDisclaimer = false,
  factsPlacement = "page",
}: {
  controlId: string;
  controlTitle?: string;
  evidence: ProwlerEvidence;
  /** The server's period answer; `null` while it is being checked, omitted when no period applies. */
  periodAnswer?: RecordPeriod | null;
  /** The period check failed, so a missing answer will not arrive by itself. */
  periodFailed?: boolean;
  showDisclaimer?: boolean;
  factsPlacement?: "page" | "stack";
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  return (
    <ContentStack>
      <InlineRow>
        <ScannerVerdictText verdict={evidence.reportedVerdict} />
        <ScannerCoverageText coverage={evidence.reportedCoverage} />
        <ImportFreshnessText freshness={evidence.freshnessAtImport} />
        {periodAnswer !== undefined && <PeriodAnswerText answer={periodAnswer ?? undefined} failed={periodFailed} />}
      </InlineRow>
      <InlineFacts
        items={[
          controlTitle ? auditT("controltitleControlControlId", { controlTitle, controlId }) : auditT("controlControlId", { controlId }),
          auditT("revisionControlRevision", { controlRevision: evidence.controlRevision }),
          <>{auditT("awsAccount")} <MachineText type="supporting" color="secondary"><bdi>{evidence.accountId}</bdi></MachineText></>,
          <>{auditT("observed")} <CheckTimestamp value={evidence.observedAt} /></>,
          <>{auditT("recorded")} <CheckTimestamp value={evidence.recordedAt} /></>,
        ]}
      />
      {showDisclaimer && (
        <Text as="p" color="secondary">{auditT("scannerReportedVerdictCollectionCoverageAndFreshnessAtImport")}</Text>
      )}
      <Facts placement={factsPlacement}>
        <MetadataListItem label={auditT("resource")}>
          <Code size="inherit">
            <bdi>
              <BreakAtSeparators value={evidence.resourceId} />
            </bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label={auditT("scannerCheck")}>
          <Code size="inherit">
            <bdi>
              <BreakAtSeparators value={evidence.checkId} />
            </bdi>
          </Code>
        </MetadataListItem>
        <MetadataListItem label={auditT("prowlerResult")}>
          <Identifier value={evidence.id} label={auditT("prowlerResultID")} />
        </MetadataListItem>
        <MetadataListItem label={auditT("sourceFingerprint")}>
          <Identifier value={evidence.sourceDigest} label={auditT("sourceFingerprint2")} />
        </MetadataListItem>
        <MetadataListItem label={auditT("submittedBy")}>
          <MemberPerson person={evidence.submittedBy} />
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );
}
