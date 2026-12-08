import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { Check } from "../api";
import type {
  FindingVerificationReceipt,
  ProwlerEffectiveVerdict,
  ProwlerEvidence,
  ProwlerFindingView,
} from "../controls/prowlerEvidenceTransport";
import { MemberPerson } from "../people/useMemberPeople";
import { prowlerScanRecordHref } from "../routes/paths";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, InlineRow, MachineText } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { PeriodAnswerText } from "./EngagementStates";
import type { AuditCheckEvidence, RecordPeriod } from "./types";

export type ParsedPinnedProwlerCheck = {
  title: string;
  status: Check["status"];
  checkedAt: string;
  scannerVersion?: string;
  sourceDigest?: string;
  findingIndex?: number;
  findingUid?: string;
  prowlerCheckId?: string;
  accountId?: string;
  region?: string;
  service?: string;
  resourceId: string;
  rawStatusCode?: string;
  scannerSuppressed: boolean;
  suppressionNote?: string;
};

const SOURCE_PATTERN = /^Prowler\s+([^\s]+)\s+JSON-OCSF\s+\((sha256:[a-f0-9]{64})\)$/;
const FINDING_DETAIL_PATTERN =
  /^Finding #(\d+)\s+\(([^)]+)\):\s+check\s+([^\s]+)\s+on\s+(.+)\s+\(([^,]+),\s+([^)]+)\)\s+reported\s+(.+)$/;

/** Extracts structured Prowler finding fields from a frozen IAN-82 check revision. */
export function parsePinnedProwlerCheck(check: Check): ParsedPinnedProwlerCheck {
  const parts = check.repository.split(" · ");
  let accountId = parts.length >= 4 && /^[0-9]{12}$/.test(parts[0] ?? "") ? parts[0] : undefined;
  let region = parts.length >= 4 ? parts[1] : undefined;
  let service = parts.length >= 4 ? parts[2] : undefined;
  let resourceId = parts.length >= 4 ? parts.slice(3).join(" · ") : check.repository;

  let scannerVersion: string | undefined;
  let sourceDigest: string | undefined;
  let findingIndex: number | undefined;
  let findingUid: string | undefined;
  let prowlerCheckId: string | undefined;
  let rawStatusCode: string | undefined;
  let scannerSuppressed = false;
  let suppressionNote: string | undefined;

  for (const obs of check.observations) {
    if (obs.label === "Prowler finding") {
      const sourceMatch = SOURCE_PATTERN.exec(obs.source);
      if (sourceMatch) {
        scannerVersion = sourceMatch[1];
        sourceDigest = sourceMatch[2];
      }
      const detailMatch = FINDING_DETAIL_PATTERN.exec(obs.detail);
      if (detailMatch) {
        findingIndex = Number(detailMatch[1]);
        findingUid = detailMatch[2];
        prowlerCheckId = detailMatch[3];
        resourceId = detailMatch[4] ?? resourceId;
        region = detailMatch[5] ?? region;
        service = detailMatch[6] ?? service;
        rawStatusCode = detailMatch[7];
      }
    } else if (obs.label === "Scanner suppression (muted)") {
      scannerSuppressed = true;
      suppressionNote = obs.detail;
    }
  }

  if (!accountId && check.source?.targetName) {
    const targetParts = check.source.targetName.split(" · ");
    if (targetParts.length >= 4 && /^[0-9]{12}$/.test(targetParts[0] ?? "")) {
      accountId = targetParts[0];
    }
  }

  return {
    title: check.title,
    status: check.status,
    checkedAt: check.checkedAt,
    scannerVersion,
    sourceDigest,
    findingIndex,
    findingUid,
    prowlerCheckId,
    accountId,
    region,
    service,
    resourceId,
    rawStatusCode,
    scannerSuppressed,
    suppressionNote,
  };
}

function ProwlerFindingVerdict({ verdict }: { verdict: ProwlerEffectiveVerdict }) {
  switch (verdict) {
    case "passed":
      return <CheckResultBadge result="passed" />;
    case "failed":
      return <CheckResultBadge result="failed" />;
    case "insufficient_evidence":
      return <CheckResultBadge result="insufficient_evidence" />;
    case "excepted":
      return <LifecycleText kind="exception" state="approved" detail="Excepted" />;
  }
}

export function ProwlerFindingMetadata({
  finding,
  controlId,
  controlTitle,
  receipt,
  periodAnswer,
  periodFailed = false,
  showDisclaimer = false,
}: {
  finding: ProwlerFindingView;
  controlId?: string;
  controlTitle?: string;
  receipt?: FindingVerificationReceipt;
  periodAnswer?: RecordPeriod | null;
  periodFailed?: boolean;
  showDisclaimer?: boolean;
}) {
  return (
    <ContentStack>
      <InlineRow>
        <ProwlerFindingVerdict verdict={finding.effectiveVerdict} />
        {finding.superseded && <LifecycleText kind="record" state="superseded" />}
        {periodAnswer !== undefined && (
          <PeriodAnswerText answer={periodAnswer ?? undefined} failed={periodFailed} />
        )}
      </InlineRow>
      <InlineFacts
        items={[
          controlId
            ? (controlTitle ? `${controlTitle} (control ${controlId})` : `Control ${controlId}`)
            : undefined,
          `Scan #${finding.scanId}`,
          receipt ? `Prowler ${receipt.finding.scannerVersion}` : undefined,
          finding.region,
          finding.service,
          finding.scannerSuppressed ? `Muted in scanner (${finding.rawStatusCode})` : undefined,
          <>Observed <CheckTimestamp value={finding.observedAt} /></>,
        ]}
      />
      {finding.suppressionNote && (
        <Text as="p" color="secondary">{finding.suppressionNote}</Text>
      )}
      {showDisclaimer && (
        <Text as="p" color="secondary">
          Scanner reported verdicts remain separate from control readiness and reviewer disposition.
        </Text>
      )}
      <Facts placement="page">
        <MetadataListItem label="Resource">
          <Code size="inherit">
            <BreakAtSeparators value={finding.resourceId} />
          </Code>
        </MetadataListItem>
        <MetadataListItem label="Scanner check">
          <Code size="inherit"><bdi>{finding.prowlerCheckId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Check">
          <Identifier value={finding.checkId} label="Prowler check ID" />
        </MetadataListItem>
        {receipt && (
          <MetadataListItem label="AWS account">
            <MachineText><bdi>{receipt.finding.accountId}</bdi></MachineText>
          </MetadataListItem>
        )}
        {receipt && (
          <MetadataListItem label="Source fingerprint">
            <Identifier value={receipt.finding.sourceDigest} label="source fingerprint" />
          </MetadataListItem>
        )}
      </Facts>
    </ContentStack>
  );
}

export function PinnedProwlerCheckMetadata({
  checkId,
  evidenceRevisionDigest,
  check,
  checkEvidence,
  scanId,
}: {
  checkId: string;
  evidenceRevisionDigest: string;
  check: Check;
  checkEvidence: AuditCheckEvidence;
  /** Operator-only scan link ID when resolved from workspace scans; always omitted for reviewers. */
  scanId?: string;
}) {
  const parsed = parsePinnedProwlerCheck(check);
  const exceptionActive =
    checkEvidence.exception?.state === "approved" || checkEvidence.coveredBy?.state === "approved";

  return (
    <ContentStack>
      <InlineRow>
        <CheckResultBadge result={parsed.status} />
        {exceptionActive && <LifecycleText kind="exception" state="approved" detail="Exception active" />}
      </InlineRow>
      <InlineFacts
        items={[
          parsed.scannerVersion ? `Prowler ${parsed.scannerVersion}` : "Prowler scan",
          parsed.accountId ? <>AWS account <MachineText><bdi>{parsed.accountId}</bdi></MachineText></> : undefined,
          parsed.region,
          parsed.service,
          parsed.scannerSuppressed
            ? `Muted in scanner${parsed.rawStatusCode ? ` (${parsed.rawStatusCode})` : ""}`
            : undefined,
          <>Observed <CheckTimestamp value={parsed.checkedAt} /></>,
          scanId ? (
            <Link href={prowlerScanRecordHref(scanId)} hasUnderline>
              Scan #{scanId}
            </Link>
          ) : undefined,
        ]}
      />
      {parsed.suppressionNote && (
        <Text as="p" color="secondary">{parsed.suppressionNote}</Text>
      )}
      <Facts placement="page">
        <MetadataListItem label="Resource">
          <Code size="inherit">
            <BreakAtSeparators value={parsed.resourceId} />
          </Code>
        </MetadataListItem>
        {parsed.prowlerCheckId && (
          <MetadataListItem label="Scanner check">
            <Code size="inherit"><bdi>{parsed.prowlerCheckId}</bdi></Code>
          </MetadataListItem>
        )}
        <MetadataListItem label="Evidence revision">
          <Identifier value={evidenceRevisionDigest} label="evidence revision fingerprint" />
        </MetadataListItem>
        {parsed.sourceDigest && (
          <MetadataListItem label="Source fingerprint">
            <Identifier value={parsed.sourceDigest} label="source fingerprint" />
          </MetadataListItem>
        )}
        <MetadataListItem label="Check">
          <Identifier value={checkId} label="check ID" />
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );
}

export default function ProwlerEvidenceMetadata({
  controlId,
  controlTitle,
  evidence,
  periodAnswer,
  periodFailed = false,
  showDisclaimer = false,
}: {
  controlId: string;
  controlTitle?: string;
  evidence: ProwlerEvidence;
  /** The server's period answer; `null` while it is being checked, omitted when no period applies. */
  periodAnswer?: RecordPeriod | null;
  /** The period check failed, so a missing answer will not arrive by itself. */
  periodFailed?: boolean;
  showDisclaimer?: boolean;
}) {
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
          controlTitle ? `${controlTitle} (control ${controlId})` : `Control ${controlId}`,
          `Revision ${evidence.controlRevision}`,
          <>AWS account <MachineText><bdi>{evidence.accountId}</bdi></MachineText></>,
          <>Observed <CheckTimestamp value={evidence.observedAt} /></>,
          <>Recorded <CheckTimestamp value={evidence.recordedAt} /></>,
        ]}
      />
      {showDisclaimer && (
        <Text as="p" color="secondary">
          Scanner reported verdict, collection coverage, and freshness at import remain separate from control readiness and reviewer disposition.
        </Text>
      )}
      <Facts placement="page">
        <MetadataListItem label="Resource">
          <Code size="inherit"><bdi>{evidence.resourceId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Scanner check">
          <Code size="inherit"><bdi>{evidence.checkId}</bdi></Code>
        </MetadataListItem>
        <MetadataListItem label="Prowler result">
          <Identifier value={evidence.id} label="Prowler result ID" />
        </MetadataListItem>
        <MetadataListItem label="Source fingerprint">
          <Identifier value={evidence.sourceDigest} label="source fingerprint" />
        </MetadataListItem>
        <MetadataListItem label="Submitted by">
          <MemberPerson person={evidence.submittedBy} />
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );
}
