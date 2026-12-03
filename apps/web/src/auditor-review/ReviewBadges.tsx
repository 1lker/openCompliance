import { Badge } from "@astryxdesign/core/Badge";
import { Code } from "@astryxdesign/core/Code";
import { Icon } from "@astryxdesign/core/Icon";
import { dispositionSpecs, followUpSpecs } from "./selectors";
import type { FollowUpStatus, FollowUpTargetDisplay, ReviewDisposition } from "./types";

export function ReviewDispositionBadge({ disposition }: { disposition: ReviewDisposition }) {
  const spec = dispositionSpecs[disposition];
  return (
    <Badge
      className={`review-badge review-badge-${disposition}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="review-badge-label">{spec.label}</span>}
    />
  );
}

export function FollowUpStatusBadge({ status }: { status: FollowUpStatus }) {
  const spec = followUpSpecs[status];
  return (
    <Badge
      className={`review-badge followup-badge-${status}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="review-badge-label">{spec.label}</span>}
    />
  );
}

export function FollowUpTargetBadge({ target }: { target: FollowUpTargetDisplay }) {
  if (target.kind === "check_wide") {
    return <Badge variant="neutral" label="Check-wide" />;
  }
  if (target.kind === "observation_labeled") {
    return (
      <Badge
        variant="neutral"
        label={
          <>
            Observation: {target.label} (<Code size="inherit">{target.observationId}</Code>)
          </>
        }
      />
    );
  }
  return (
    <Badge
      variant="neutral"
      label={
        <>
          Observation <Code size="inherit">{target.observationId}</Code>
        </>
      }
    />
  );
}
