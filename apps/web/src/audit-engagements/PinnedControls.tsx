import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Fragment } from "react";
import { DateText } from "../ui/DateText";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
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
          return (
            <ListItem
              key={`${control.controlId}:${control.revision}`}
              align="start"
              label={control.title}
              description={
                <TightStack>
                  <InlineFacts
                    items={[
                      `Revision ${control.revision}`,
                      applicabilityLabel(control.applicability),
                      <Fragment key="review">Next review <DateText value={control.nextReviewOn} /></Fragment>,
                      control.owner ? <bdi key="owner">{personName(control.owner)}</bdi> : false,
                    ]}
                  />
                  {disposition && (
                    <DispositionText
                      disposition={disposition.disposition}
                      reviewer={disposition.reviewerName}
                    />
                  )}
                </TightStack>
              }
              endContent={onInspect ? (
                <Button
                  label={`Inspect ${control.title}, revision ${control.revision}`}
                  variant="ghost"
                  aria-current={selected ? "true" : undefined}
                  onClick={() => onInspect(control)}
                >
                  Inspect
                </Button>
              ) : undefined}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
