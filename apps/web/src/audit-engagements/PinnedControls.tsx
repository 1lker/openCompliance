import { Fragment } from "react";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import { controlSelectionKey, type TargetDispositionSummary } from "./helpers";
import type { PinnedControlApplicability, SelectedControl } from "./types";

function applicabilityLabel(value: PinnedControlApplicability): string {
  return value === "excluded" ? "Excluded" : "Applicable";
}

/** Control register records pinned into the engagement at their exact revision. */
export default function PinnedControls({
  items,
  headingLevel = 3,
  dispositions,
  activeControl,
  onInspect,
}: {
  items: readonly SelectedControl[];
  headingLevel?: 2 | 3;
  dispositions?: ReadonlyMap<string, TargetDispositionSummary>;
  activeControl?: { controlId: string; revision: number } | null;
  onInspect?: (control: SelectedControl) => void;
}) {
  return (
    <Region
      title={`Controls (${items.length})`}
      headingId="pinned-controls-heading"
      level={headingLevel}
    >
      <Rows aria-label="Pinned controls">
        {items.map((control) => {
          const key = controlSelectionKey(control);
          const disposition = dispositions?.get(key);
          const selected = Boolean(
            activeControl
            && activeControl.controlId === control.controlId
            && activeControl.revision === control.revision,
          );
          const metaTitle = [
            `Revision ${control.revision}`,
            applicabilityLabel(control.applicability),
            `Next review ${formatDate(control.nextReviewOn)}`,
            control.owner ? personName(control.owner) : null,
          ].filter(Boolean).join(" · ");
          return (
            <ListRow
              key={`${control.controlId}:${control.revision}`}
              title={control.title}
              status={disposition ? (
                <DispositionText
                  disposition={disposition.disposition}
                  reviewer={disposition.reviewerName}
                />
              ) : undefined}
              meta={(
                <InlineFacts
                  items={[
                    `Revision ${control.revision}`,
                    applicabilityLabel(control.applicability),
                    <Fragment key="review">Next review <DateText value={control.nextReviewOn} /></Fragment>,
                    control.owner ? <bdi key="owner">{personName(control.owner)}</bdi> : false,
                  ]}
                />
              )}
              metaTitle={metaTitle}
              onActivate={onInspect ? () => onInspect(control) : undefined}
              activateLabel={onInspect ? `Inspect ${control.title}, revision ${control.revision}` : undefined}
              isCurrent={selected}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
