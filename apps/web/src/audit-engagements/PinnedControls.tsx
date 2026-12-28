import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Fragment, useMemo } from "react";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { personName } from "../ui/personName";
import { Region } from "../ui/Region";
import { DispositionText } from "../ui/status/DispositionText";
import { controlSelectionKey, type TargetDispositionSummary } from "./helpers";
import type { PinnedControlApplicability, SelectedControl } from "./types";
import { PinnedPages } from "./PinnedPages";

function applicabilityLabel(value: PinnedControlApplicability): string {
  return value === "excluded" ? translate("excluded") : translate("applicable");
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
  const { t: auditT } = useTranslation("audit-engagements");
  // By title: the server answers in record-id order, in which nobody finds a control across pages.
  const byTitle = useMemo(
    () => [...items].sort((left, right) => left.title.localeCompare(right.title, undefined, { numeric: true })),
    [items],
  );
  const activeIndex = byTitle.findIndex((control) => control.controlId === activeControl?.controlId && control.revision === activeControl.revision);
  return (
    <Region
      title={auditT("controlsValue")}
      meta={inlineCount(items.length)}
      headingId="pinned-controls-heading"
      level={headingLevel}
    >
      <PinnedPages items={byTitle} label={auditT("pinnedControls")} activeIndex={activeIndex}>
        {(shown) => (
          <Rows aria-label={auditT("pinnedControls")}>
            {shown.map((control) => {
              const key = controlSelectionKey(control);
              const disposition = dispositions?.get(key);
              const selected = Boolean(
                activeControl
                && activeControl.controlId === control.controlId
                && activeControl.revision === control.revision,
              );
              const metaTitle = [
                auditT("revisionRevision", { revision: inlineCount(control.revision) }),
                applicabilityLabel(control.applicability),
                auditT("nextReviewNextReviewOn", { nextReviewOn: formatDate(control.nextReviewOn) }),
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
                        auditT("revisionRevision", { revision: inlineCount(control.revision) }),
                        applicabilityLabel(control.applicability),
                        <Fragment key="review">{auditT("nextReview")} <DateText value={control.nextReviewOn} /></Fragment>,
                        control.owner ? <bdi key="owner">{personName(control.owner)}</bdi> : false,
                      ]}
                    />
                  )}
                  metaTitle={metaTitle}
                  onActivate={onInspect ? () => onInspect(control) : undefined}
                  activateLabel={onInspect ? auditT("inspectTitleRevisionRevision", { title: control.title, revision: inlineCount(control.revision) }) : undefined}
                  isCurrent={selected}
                />
              );
            })}
          </Rows>
        )}
      </PinnedPages>
    </Region>
  );
}
