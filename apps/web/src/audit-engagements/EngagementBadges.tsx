import { Badge } from "@astryxdesign/core/Badge";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import type { FreshnessAtImport, ReportedCoverage, ReportedVerdict } from "../controls/prowlerEvidenceTransport";
import type {
  AuditFeedbackKind,
  GoverningDateKind,
  RecordedDisposition,
  RecordPeriod,
  ReportOutcome,
} from "./types";

type BadgeTone = "neutral" | "warning" | "error";

export type BadgeSpec = {
  label: ReactNode;
  icon: IconName;
  variant: BadgeTone;
  toneClass: string;
};

export const REPORT_OUTCOMES: Record<ReportOutcome, BadgeSpec> = {
  finding_confirmed: {
    label: "Finding confirmed",
    icon: "error",
    variant: "error",
    toneClass: "engagements-badge-error",
  },
  still_open: {
    label: "Still open",
    icon: "warning",
    variant: "error",
    toneClass: "engagements-badge-error",
  },
  inconclusive: {
    label: "Inconclusive",
    icon: "info",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
  resolved: {
    label: "Resolved",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
};

const DISPOSITIONS: Record<RecordedDisposition, BadgeSpec> = {
  accepted: {
    label: "Accepted",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  follow_up_requested: {
    label: "Follow-up requested",
    icon: "info",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
  exception_noted: {
    label: "Exception noted",
    icon: "warning",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
};

const FEEDBACK_KINDS: Record<AuditFeedbackKind, BadgeSpec> = {
  disposition: {
    label: "Disposition",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  follow_up: {
    label: "Follow-up",
    icon: "info",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
  response: {
    label: "Response",
    icon: "chevronRight",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  resolution: {
    label: "Resolution",
    icon: "checkDouble",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
};

export function SemanticBadge({ spec }: { spec: BadgeSpec }) {
  return (
    <Badge
      className={`engagements-badge ${spec.toneClass}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="result-label">{spec.label}</span>}
    />
  );
}

export function EngagementStateBadge({
  revoked,
  periodUntil,
}: {
  revoked: boolean;
  periodUntil: string;
}) {
  const ended = !revoked && periodUntil <= new Date().toISOString().slice(0, 10);
  return (
    <SemanticBadge
      spec={
        revoked || ended
          ? {
              label: revoked ? "Revoked" : "Period ended",
              icon: revoked ? "close" : "info",
              variant: "warning",
              toneClass: "engagements-badge-warning",
            }
          : {
              label: "Active",
              icon: "check",
              variant: "neutral",
              toneClass: "engagements-badge-neutral",
            }
      }
    />
  );
}

const GOVERNING_DATE_LABELS: Record<GoverningDateKind, string> = {
  pull_request_merged_on: "Merged",
  checked_on: "Checked",
  assessed_on: "Assessed",
  evidence_on: "Evidence dated",
  observed_on: "Observed",
};

/** The server's period answer for one record: what date governs it and whether that date is inside. */
export function PeriodAnswerBadge({ answer }: { answer?: RecordPeriod }) {
  if (!answer) {
    return <Text as="span" type="supporting" color="secondary" role="status">Checking period</Text>;
  }
  if (answer.status === "unavailable" || !answer.governingDate || !answer.governingDateKind) {
    return (
      <SemanticBadge
        spec={{
          label: "Unavailable",
          icon: "warning",
          variant: "warning",
          toneClass: "engagements-badge-warning",
        }}
      />
    );
  }
  const inside = answer.status === "in_period";
  return (
    <SemanticBadge
      spec={{
        label: (
          <>
            {GOVERNING_DATE_LABELS[answer.governingDateKind]}{" "}
            <time dateTime={answer.governingDate}>{answer.governingDate}</time>
            {inside ? " · in period" : " · outside period"}
          </>
        ),
        icon: inside ? "check" : "warning",
        variant: inside ? "neutral" : "warning",
        toneClass: inside ? "engagements-badge-neutral" : "engagements-badge-warning",
      }}
    />
  );
}

/** Marks a row the server refused when the engagement was submitted. */
export function RefusedBadge() {
  return (
    <SemanticBadge
      spec={{
        label: "Refused on submit",
        icon: "warning",
        variant: "warning",
        toneClass: "engagements-badge-warning",
      }}
    />
  );
}

export function ReportOutcomeBadge({ outcome }: { outcome: ReportOutcome }) {
  return <SemanticBadge spec={REPORT_OUTCOMES[outcome]} />;
}

export function DispositionBadge({ disposition }: { disposition: RecordedDisposition }) {
  return <SemanticBadge spec={DISPOSITIONS[disposition]} />;
}

export function FeedbackKindBadge({ kind }: { kind: AuditFeedbackKind }) {
  return <SemanticBadge spec={FEEDBACK_KINDS[kind]} />;
}

const PROWLER_VERDICTS: Record<ReportedVerdict, BadgeSpec> = {
  pass: {
    label: "Scanner reported: Pass",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  fail: {
    label: "Scanner reported: Fail",
    icon: "close",
    variant: "error",
    toneClass: "engagements-badge-error",
  },
};

const PROWLER_COVERAGE: Record<ReportedCoverage, BadgeSpec> = {
  complete: {
    label: "Coverage: Complete",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  partial: {
    label: "Coverage: Partial",
    icon: "warning",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
  unknown: {
    label: "Coverage: Unknown",
    icon: "info",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
};

const PROWLER_FRESHNESS: Record<FreshnessAtImport, BadgeSpec> = {
  recent: {
    label: "Freshness at import: Recent",
    icon: "info",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  stale: {
    label: "Freshness at import: Stale",
    icon: "warning",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
};

export function ProwlerVerdictBadge({ verdict }: { verdict: ReportedVerdict }) {
  return <SemanticBadge spec={PROWLER_VERDICTS[verdict]} />;
}

export function ProwlerCoverageBadge({ coverage }: { coverage: ReportedCoverage }) {
  return <SemanticBadge spec={PROWLER_COVERAGE[coverage]} />;
}

export function ProwlerFreshnessBadge({ freshness }: { freshness: FreshnessAtImport }) {
  return <SemanticBadge spec={PROWLER_FRESHNESS[freshness]} />;
}

export function ProwlerPinnedBadge() {
  return (
    <SemanticBadge
      spec={{
        label: "Pinned",
        icon: "check",
        variant: "neutral",
        toneClass: "engagements-badge-neutral",
      }}
    />
  );
}

export function ThreadStatusBadge({ resolved }: { resolved: boolean }) {
  return (
    <SemanticBadge
      spec={
        resolved
          ? {
              label: "Resolved",
              icon: "checkDouble",
              variant: "neutral",
              toneClass: "engagements-badge-neutral",
            }
          : {
              label: "Open",
              icon: "info",
              variant: "warning",
              toneClass: "engagements-badge-warning",
            }
      }
    />
  );
}

function SkeletonBlock({
  width = "100%",
  height = 4,
  radius = 1,
}: {
  width?: string;
  height?: number;
  radius?: SkeletonRadius;
}) {
  return (
    <Skeleton
      className="workspace-feedback-shape"
      width={width}
      height={`var(--spacing-${height})`}
      radius={radius}
    />
  );
}

export function EngagementsSkeleton({ label = "Loading audit engagements" }: { label?: string }) {
  return (
    <div className="workspace-feedback">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true" className="evidence-layout">
          <div className="engagements-panel workspace-feedback-panel">
            <div className="engagements-panel-header">
              <SkeletonBlock width="min(70%, 9rem)" height={5} />
            </div>
            <VStack gap={3} padding={4}>
              {[0, 1, 2].map((index) => (
                <VStack key={index} gap={1}>
                  <SkeletonBlock width={index % 2 === 0 ? "82%" : "70%"} />
                  <SkeletonBlock width="55%" height={3} />
                </VStack>
              ))}
            </VStack>
          </div>
          <VStack gap={5} className="engagements-detail-sheet workspace-feedback-sheet">
            <VStack gap={2}>
              <SkeletonBlock width="min(82%, 16rem)" height={6} />
              <SkeletonBlock width="min(60%, 10rem)" height={4} />
            </VStack>
            <SkeletonBlock width="100%" height={10} radius={2} />
            <Divider />
            <SkeletonBlock width="100%" height={10} radius={2} />
          </VStack>
        </div>
      </div>
    </div>
  );
}
