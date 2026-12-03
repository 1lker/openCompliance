import { Badge } from "@astryxdesign/core/Badge";
import { Divider } from "@astryxdesign/core/Divider";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { isValidIsoDate } from "./helpers";
import type { FreshnessAtImport, ReportedCoverage, ReportedVerdict } from "../controls/prowlerEvidenceTransport";
import type { AuditFeedbackKind, RecordedDisposition, ReportOutcome } from "./types";

type BadgeTone = "neutral" | "warning" | "error";

export type BadgeSpec = {
  label: string;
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

export function EngagementStateBadge({ revoked }: { revoked: boolean }) {
  return (
    <SemanticBadge
      spec={
        revoked
          ? {
              label: "Revoked",
              icon: "close",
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

export function PeriodCoverageBadge({
  date,
  periodFrom,
  periodUntil,
}: {
  date: string;
  periodFrom: string;
  periodUntil: string;
}) {
  if (!isValidIsoDate(periodFrom) || !isValidIsoDate(periodUntil) || periodFrom >= periodUntil) {
    return null;
  }
  const inside = date >= periodFrom && date < periodUntil;
  return (
    <SemanticBadge
      spec={
        inside
          ? {
              label: "In period",
              icon: "check",
              variant: "neutral",
              toneClass: "engagements-badge-neutral",
            }
          : {
              label: "Outside period",
              icon: "warning",
              variant: "warning",
              toneClass: "engagements-badge-warning",
            }
      }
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
