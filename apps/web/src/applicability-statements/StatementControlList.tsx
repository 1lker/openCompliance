import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useIsNarrow } from "../ui/breakpoints";
import { InlineFacts, ListRow, Rows, TightStack } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { WrittenText } from "../ui/WrittenText";
import { applicabilityLabels, implementationLabels, type StatementEntry } from "./transport";

/** Revision, then the implementation status once one is recorded. */
export function StatementEntryMeta({ entry }: { entry: StatementEntry }) {
  const { t } = useTranslation("audit-review");
  return (
    <InlineFacts
      items={[
        t("revisionNumber", { revision: formatCount(entry.controlRevision) }),
        entry.implementationStatus ? implementationLabels[entry.implementationStatus] : false,
      ]}
    />
  );
}

/** The statement's decision for a control, stated for every control: neither "Applicable" nor "Excluded" is implied. */
export function StatementDecision({ entry }: { entry: StatementEntry }) {
  return <Text>{applicabilityLabels[entry.applicability]}</Text>;
}

/** The statement's own rationale, the control's rationale (muted, named when both exist), and the control's scope. */
function EntryBody({ entry }: { entry: StatementEntry }) {
  const { t } = useTranslation("audit-review");
  return (
    <>
      {entry.rationale && <WrittenText>{entry.rationale}</WrittenText>}
      {entry.controlApplicabilityRationale && (
        <WrittenText color="secondary">
          {entry.rationale ? t("rationaleText", { rationale: entry.controlApplicabilityRationale }) : entry.controlApplicabilityRationale}
        </WrittenText>
      )}
      <WrittenText color="secondary">{t("scopeText", { scope: entry.controlScope })}</WrittenText>
    </>
  );
}

/**
 * The control revisions pinned to an applicability statement (IAN-290), one `ListRow` each at every width: the
 * control's title with the statement's decision in the status slot, revision and implementation on the meta line,
 * and the rationale and scope as the row body. Operators' statement pages supply `controlHref` (and `onOpenControl`
 * on desktop) to open the Control peek or full record; audit engagement views omit them so reviewers never receive
 * operator-only control links.
 */
export default function StatementControlList({
  entries,
  total,
  showCount = true,
  pageStart,
  pagination,
  controlHref,
  onOpenControl,
  activeControlId,
  originLabel,
}: {
  entries: readonly StatementEntry[];
  total: number;
  /** Callers that place the count in a `Region` heading set this to false so the count is shown once. */
  showCount?: boolean;
  /** For a list shown one page at a time: how many controls come before this page, so the count names its range. */
  pageStart?: number;
  pagination?: ReactNode;
  controlHref?: (entry: StatementEntry) => string;
  onOpenControl?: (entry: StatementEntry) => void;
  activeControlId?: string | null;
  originLabel?: string;
}) {
  const { t } = useTranslation("audit-review");
  const usePeek = !useIsNarrow();

  const rows = (
    <OriginScope origin={controlHref ? originLabel : undefined}>
      <Rows aria-label={t("statementControls")}>
        {entries.map((entry) => (
          <ListRow
            key={entry.controlId}
            title={entry.controlTitle}
            href={controlHref?.(entry)}
            onActivate={controlHref && usePeek && onOpenControl ? () => onOpenControl(entry) : undefined}
            isCurrent={Boolean(controlHref) && usePeek && activeControlId === entry.controlId}
            status={<StatementDecision entry={entry} />}
            meta={<StatementEntryMeta entry={entry} />}
            body={<EntryBody entry={entry} />}
          />
        ))}
      </Rows>
      {pagination}
    </OriginScope>
  );

  if (!showCount) return rows;

  return (
    <TightStack>
      <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
        {pageStart !== undefined && (pageStart > 0 || entries.length < total)
          ? t("showingControls", { start: formatCount(entries.length > 0 ? pageStart + 1 : 0), end: formatCount(pageStart + entries.length), count: total, total: formatCount(total) })
          : t("controlRange", { shown: formatCount(entries.length), count: total, total: formatCount(total) })}
      </Text>
      {rows}
    </TightStack>
  );
}
