import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { Fragment, useEffect, type ReactNode } from "react";
import { controlRecordHref, type ControlTab } from "../controls/links";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { evidenceHref } from "../overview-workflow/workflowState";
import { policyRecordHref } from "../policies/policyRoute";
import PolicyStatus from "../policies/PolicyStatus";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import {
  ContentStack,
  DividerRows,
  InlineFacts,
  MachineText,
  PageFailure,
  ProgressFigure,
  Region,
  RegisterTable,
  RowHoverActions,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { DocumentsNotCollectedText } from "../ui/status/DocumentsNotCollectedText";
import { FreshnessText, type FreshnessState } from "../ui/status/FreshnessText";
import { ChartPair, Donut, RankedBars, type DonutSegment } from "../ui/charts";
import { LifecycleText } from "../ui/status/LifecycleText";
import { PeriodCoverageText } from "../ui/status/PeriodCoverageText";
import { PolicyGapText } from "../ui/status/PolicyGapText";
import { ReadinessText } from "../ui/status/ReadinessText";
import { StatusMark } from "../ui/status/StatusMark";
import { packHref } from "./pack-display";
import type { AuditPeriod, ControlPeriods, FrameworkReadiness, PackKey, ReadinessFigure, ReadinessReading, Requirement } from "./transport";

/** The lists a readiness part opens, by their `missing` search value. */
export const MISSING_PARTS = ["requirements", "controls", "checks", "policies", "documents"] as const;
export type MissingPart = (typeof MISSING_PARTS)[number];

export function parseMissingPart(value: string | null): MissingPart | undefined {
  return MISSING_PARTS.find((part) => part === value);
}

/**
 * The readiness figure as words, never a percentage without its count: `77% ready · 24 of 31 requirements met · 5 due
 * soon` on the framework page, `77% · 24 of 31` where space is short (the framework list and Home).
 */
export function readinessWords(figure: ReadinessFigure, length: "long" | "short") {
  if (figure.percent === null || figure.percent === undefined) return "No requirement applies";
  if (length === "short") return `${figure.percent}% · ${figure.met} of ${figure.applicable}`;
  const dueSoon = figure.dueSoon > 0 ? ` · ${figure.dueSoon} due soon` : "";
  return `${figure.percent}% ready · ${figure.met} of ${figure.applicable} requirements met${dueSoon}`;
}

/**
 * An active framework's readiness as one bar with its percentage and count ("0% · 0 of 33"): Home's framework tile, the
 * framework list's rows and the framework peek all draw it through this, so the figure reads alike everywhere.
 */
export function ReadinessFigure({ figure, isLabelHidden }: { figure: ReadinessFigure; isLabelHidden?: boolean }) {
  return (
    <ProgressFigure
      label="Readiness"
      isLabelHidden={isLabelHidden}
      value={figure.met}
      max={Math.max(figure.applicable, 1)}
      facts={readinessFigureFacts(figure)}
    />
  );
}

/** The two facts under a readiness bar: the percentage and the count it is made of. */
export function readinessFigureFacts(figure: ReadinessFigure): readonly [ReactNode, ReactNode] {
  return [
    <Text key="percent" type="supporting" color="secondary" hasTabularNumbers>{`${figure.percent}%`}</Text>,
    <Text key="count" type="supporting" color="secondary" hasTabularNumbers>{`${figure.met} of ${figure.applicable}`}</Text>,
  ];
}

/** The one rule, kept short so the readiness header stays scannable. */
export const READINESS_RULE =
  "Met when mapped controls have current evidence, passing checks and required policies in force.";

const MISSING_TITLES: Record<MissingPart, string> = {
  requirements: "Requirements not met",
  controls: "Controls without current evidence",
  checks: "Checks not passing",
  policies: "Policies not in force",
  documents: "Evidence documents not collected",
};

/** What to do when a part counts nothing at all. */
const NOTHING_COUNTED: Record<MissingPart, string> = {
  requirements: "Every control mapped to this framework is excluded in the Statement of Applicability.",
  controls: "No applicable control is mapped. Map a control to a requirement to count it.",
  checks: "No check is pinned to a mapped control. Pin a check to a control to count it.",
  policies: "This framework requires no policy and none is linked to a mapped control. Link a policy to a control from Policies to count it.",
  documents: "No mapped control asks for an evidence document. Add an evidence item to a control to count it.",
};

function missingHref(pack: PackKey, part: MissingPart, period: string | null) {
  return packHref(pack, undefined, part, period);
}

/**
 * A link to one missing list. The list that is open marks its link current (DESIGN.md 1.5): no underline, the
 * primary text colour and a heavier weight, where the others stay underlined links.
 */
function MissingLink({ pack, period, part, active, label, type, children }: {
  pack: PackKey;
  period: string | null;
  part: MissingPart;
  active?: MissingPart;
  label?: string;
  type?: "inherit";
  children: ReactNode;
}) {
  const current = part === active;
  return (
    <Link href={missingHref(pack, part, period)} label={label} type={type} aria-current={current ? "true" : undefined}
      color="primary" weight={current ? "semibold" : undefined}>
      {children}
    </Link>
  );
}

/**
 * PREVIEW (catalog 04): the mapped controls by how their evidence stands, from the readiness read: current evidence and
 * passing checks (met), current evidence held back by a check, then due soon, stale and never provided.
 */
function ControlEvidenceDonut({ controls }: { controls: FrameworkReadiness["controls"] }) {
  const by = (state: FreshnessState) => controls.missing.filter((gap) => gap.freshness.state === state).length;
  const segments: DonutSegment[] = [
    { key: "met", label: "Current", value: controls.met, tone: "success" },
    { key: "check", label: "Check not passing", value: by("current"), tone: "error" },
    { key: "due", label: "Due soon", value: by("due_soon"), tone: "warning" },
    { key: "stale", label: "Stale", value: by("stale"), tone: "error" },
    { key: "never", label: "Never provided", value: by("never_provided"), tone: "neutral" },
  ];
  return (
    <Donut
      aria-label="Controls by evidence"
      segments={segments.filter((segment) => segment.value > 0 || segment.key === "met")}
      centre={controls.total}
      caption="controls"
    />
  );
}

/** The selector's value for today's figure: never an audit period's ID, which is letters, digits, `-` and `_`. */
const TODAY = "@today";

/**
 * Reads the figure today or as of one closed audit period's last day. Each period is named with that day: the
 * period's last day for an operating period, the as-of date for a point-in-time engagement.
 */
function PeriodSelector({ periods, period, onReadOn }: {
  periods: AuditPeriod[];
  period: string | null;
  onReadOn: (period: string | null) => void;
}) {
  const options = [
    { value: TODAY, label: "Today" },
    ...periods.map((entry) => ({ value: entry.engagementId, label: `${entry.title} · ${formatDate(entry.lastDay)}` })),
  ];
  return (
    <Selector label="Audit period" isLabelHidden variant="secondary" value={period ?? TODAY} options={options}
      onChange={(value) => onReadOn(value === TODAY ? null : value)} />
  );
}

/**
 * The framework page's readiness: the one figure, how the rest of the requirements stand, and the four parts, each
 * linked to what it is missing. The rule it counts by is written under the heading. A framework with closed audit
 * periods reads the figure as of one of their last days, labelled with that date; nothing recorded after it counts.
 */
export function ReadinessSummary({ pack, reading, periods, period, periodUnavailable, failed, active, onRetry, onReadOn }: {
  pack: PackKey;
  /** This reading, never another period's that stands in while it is read. */
  reading: ReadinessReading | undefined;
  /** The framework's closed audit periods, from the last reading while this one is read. */
  periods: AuditPeriod[];
  /** The closed audit period read; today's figure without one. */
  period: string | null;
  /** The period asked for is not a closed audit period of this framework. */
  periodUnavailable: boolean;
  /** The read failed. Without a last result the region says so with Retry; with one, the page's refresh banner does. */
  failed: boolean;
  /** The part whose missing list is open. */
  active?: MissingPart;
  onRetry: () => void;
  onReadOn: (period: string | null) => void;
}) {
  const readiness = reading?.readiness;
  // The selector waits for the closed periods, and a period that is not one of them offers today's figure instead.
  const selector = periods.length > 0 && !periodUnavailable
    ? <PeriodSelector periods={periods} period={period} onReadOn={onReadOn} />
    : undefined;
  const body = (): ReactNode => {
    if (periodUnavailable) {
      return (
        <EmptyState title="Audit period not available" isCompact headingLevel={3}
          description="Readiness can be read as of a closed audit period of this framework only. It may have been revoked or not have ended yet."
          actions={<Button label="Show today's readiness" variant="secondary" onClick={() => onReadOn(null)} />} />
      );
    }
    if (!readiness) {
      return failed ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          title="Could not load readiness."
          onRetry={onRetry}
        />
      ) : (
        <RegionSkeleton label="Loading readiness" rows={3} />
      );
    }
    const { figure } = readiness;
    const unmet = figure.notMet;
    const unmappedFramework = readiness.controls.total === 0;
    const partItems = [
      {
        part: "controls" as const,
        label: "Controls with current evidence",
        data: readiness.controls,
      },
      {
        part: "checks" as const,
        label: "Checks passing",
        data: readiness.checks,
      },
      {
        part: "policies" as const,
        label: "Policies in force",
        data: readiness.policies,
      },
      {
        part: "documents" as const,
        label: "Evidence documents collected",
        data: readiness.evidenceDocuments,
      },
    ].filter(({ data }) => !unmappedFramework || data.total > 0);
    return (
      <ContentStack>
        <TightStack>
          {figure.percent === null || figure.percent === undefined ? (
            <Text weight="semibold">No requirement applies</Text>
          ) : (
            <InlineFacts
              tone="body"
              items={[
                <Text key="pct" as="span" weight="semibold" hasTabularNumbers>{figure.percent}% ready</Text>,
                <Text key="met" as="span" weight="semibold" hasTabularNumbers>{figure.met} of {figure.applicable} requirements met</Text>,
                figure.dueSoon > 0 && <Text key="due" as="span" weight="semibold" hasTabularNumbers>{figure.dueSoon} due soon</Text>,
              ]}
            />
          )}
          {(unmet > 0 || figure.notApplicable > 0) && (
            <InlineFacts
              items={[
                figure.notApplicable > 0 && (
                  <Text key="na" as="span" type="supporting" color="secondary" hasTabularNumbers>
                    {figure.notApplicable} not applicable
                  </Text>
                ),
                unmet > 0 && (
                  <MissingLink key="unmet" pack={pack} period={period} part="requirements" active={active} type="inherit">
                    Requirements not met ({unmet})
                  </MissingLink>
                ),
              ]}
            />
          )}
        </TightStack>
        {partItems.length > 0 && (
          <ChartPair
            items={[
              {
                title: "What is in place",
                chart: (
                  <RankedBars
                    aria-label="Readiness parts"
                    items={partItems.map(({ part, label, data }) => ({
                      key: part,
                      label: <MissingLink pack={pack} period={period} part={part} active={active} label={`${label}: ${data.met} of ${data.total}`}>{label}</MissingLink>,
                      value: `${data.met} of ${data.total}`,
                      part: data.met,
                      whole: data.total,
                    }))}
                  />
                ),
              },
              {
                title: "Controls by evidence",
                chart: <ControlEvidenceDonut controls={readiness.controls} />,
              },
            ]}
          />
        )}
      </ContentStack>
    );
  };
  const asOf = !reading || periodUnavailable ? undefined
    : reading.period ? <>As of <DateText value={reading.readiness.judgedOn} /></>
      : <>As of <DateText value={reading.readiness.asOf} withTime /></>;
  return (
    <Region title="Readiness" level={2} headingId="framework-readiness-heading" description={READINESS_RULE}
      meta={asOf} actions={selector}>
      {body()}
    </Region>
  );
}

/** A schedule period's dates and whether evidence covered it, as the facts of one line. */
function SchedulePeriods({ periods }: { periods: ControlPeriods["periods"] }) {
  return (
    <DividerRows kind="log">
      {periods.map((entry) => (
        <InlineFacts
          key={entry.start}
          tone="body"
          items={[
            <Text key="range" as="span"><DateText value={entry.start} /> – <DateText value={entry.end} /></Text>,
            <PeriodCoverageText key="state" state={entry.state} />,
          ]}
        />
      ))}
    </DividerRows>
  );
}

type ControlPeriodsRow = Keyed<ControlPeriods>;

/**
 * For an operating period (a Type 2 examination): each applicable mapped control with recurring evidence, and each
 * period of its schedule inside the audit period with whether evidence covered it by the audit period's last day. It is
 * DESIGN.md pattern 15 in its list form at every width: the controls' schedules differ, so they share no columns.
 */
export function EvidencePeriods({ period, controls, canOpenControls = true }: {
  period: AuditPeriod;
  controls: ControlPeriods[];
  canOpenControls?: boolean;
}) {
  const range = period.startsOn ? <><DateText value={period.startsOn} /> – <DateText value={period.lastDay} /></> : undefined;
  const control = (row: ControlPeriodsRow) => <ControlLink id={row.controlId} title={row.title} canOpenControls={canOpenControls} />;
  return (
    <Region title="Evidence by period" level={2} headingId="framework-evidence-periods-heading" meta={range}>
      <RegisterTable<ControlPeriodsRow>
        kind="log"
        aria-labelledby="framework-evidence-periods-heading"
        data={controls.map((row) => ({ ...row, key: row.controlId }))}
        idKey="key"
        verticalAlign="top"
        emptyState={<EmptyState title="No recurring evidence" isCompact headingLevel={3}
          description="No applicable mapped control asks for evidence on a schedule. Set how often a control needs evidence to see its periods here." />}
        columns={[
          { key: "control", header: "Control", width: proportional(2), renderCell: control },
          { key: "periods", header: "Periods", width: proportional(3), renderCell: (row) => <SchedulePeriods periods={row.periods} /> },
        ]}
        narrowColumns={[{
          key: "control", header: "Control",
          renderCell: (row) => <TightStack>{control(row)}<SchedulePeriods periods={row.periods} /></TightStack>,
        }]}
      />
    </Region>
  );
}

/**
 * Requirement identifiers, each linked to its requirement in the tree. The tree and a requirement's detail are judged
 * today, so the link leaves an audit period's reading.
 */
function RequirementCodes({ pack, identifiers, supporting = false }: { pack: PackKey; identifiers: string[]; supporting?: boolean }) {
  if (identifiers.length === 0) return <Text type="supporting" color="secondary">No requirement</Text>;
  return (
    <Text type={supporting ? "supporting" : undefined}>
      {identifiers.map((identifier, index) => (
        <Fragment key={identifier}>
          {index > 0 && ", "}
          <Link href={packHref(pack, identifier, undefined, null)} type={supporting ? "inherit" : undefined} color="inherit">
            <MachineText as="span" type={supporting ? "supporting" : undefined}>{identifier}</MachineText>
          </Link>
        </Fragment>
      ))}
    </Text>
  );
}

function ControlLink({
  id,
  title,
  supporting = false,
  canOpenControls = true,
  isCurrent = false,
  onOpenControl,
}: {
  id: string;
  title: string;
  supporting?: boolean;
  canOpenControls?: boolean;
  isCurrent?: boolean;
  onOpenControl?: (controlId: string, options?: { tab?: ControlTab }) => void;
}) {
  if (!canOpenControls) {
    return <Text type={supporting ? "supporting" : undefined} dir="auto">{title}</Text>;
  }
  return (
    <Text type={supporting ? "supporting" : undefined}>
      <Link
        href={controlRecordHref(id)}
        type={supporting ? "inherit" : undefined}
        color="inherit"
        aria-current={isCurrent ? "true" : undefined}
        onClick={onOpenControl ? (event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          onOpenControl(id);
        } : undefined}
      >
        {title}
      </Link>
    </Text>
  );
}

/** Concise blocker lines explaining why an unmet requirement is held back, derived from readiness gaps. */
function requirementBlockerReasons(
  row: FrameworkReadiness["requirements"][number],
  readiness: FrameworkReadiness,
  requirementMap: ReadonlyMap<string, Requirement>,
): string[] {
  const { identifier } = row;
  const retired = row.retiredControlCount ?? 0;
  const noControl = retired > 0
    ? (retired === 1 ? "Mapped control retired" : `${retired} mapped controls retired`)
    : "No control mapped";
  const req = requirementMap.get(identifier);
  if (req && req.state === "no_control") return [noControl];
  const reasons: string[] = [];
  if (readiness.controls.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push("Control evidence missing");
  }
  if (readiness.checks.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push("Check not passing");
  }
  if (readiness.evidenceDocuments.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push("Evidence document missing");
  }
  if (readiness.policies.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push("Policy not in force");
  }
  return reasons.length > 0 ? reasons : [noControl];
}

type Column<T extends Record<string, unknown>> = {
  key: string;
  header: ReactNode;
  width?: TableColumn<T>["width"];
  align?: TableColumn<T>["align"];
  /** Where the column goes on a narrow row: supporting line, status line, or trailing menu column. */
  narrow?: "supporting" | "status" | "action";
  renderCell: (row: T, narrow: boolean) => ReactNode;
  /** The cell as separate pieces on a narrow row's line, when it stacks more than one fact. */
  renderPieces?: (row: T) => ReactNode[];
};
type Keyed<T> = T & { key: string };
type RequirementRow = Keyed<FrameworkReadiness["requirements"][number]>;
type ControlRow = Keyed<FrameworkReadiness["controls"]["missing"][number]>;
type CheckRow = Keyed<FrameworkReadiness["checks"]["missing"][number]>;
type PolicyRow = Keyed<FrameworkReadiness["policies"]["missing"][number]>;
type DocumentRow = Keyed<FrameworkReadiness["evidenceDocuments"]["missing"][number]>;

function wideColumns<T extends Record<string, unknown>>(columns: Column<T>[]): TableColumn<T>[] {
  return columns.map((column) => ({
    key: column.key,
    header: column.header,
    width: column.width,
    align: column.align,
    renderCell: (row: T) => column.renderCell(row, false),
  }));
}

/**
 * On a narrow screen a row is three layers at most (DESIGN.md 4.3): the first column as its title, the supporting
 * columns on one line, then its status with the requirements it touches. Any row menu stays in its trailing column.
 */
function narrowColumns<T extends Record<string, unknown>>(columns: Column<T>[]): TableColumn<T>[] {
  const [first, ...rest] = columns;
  if (!first) return [];
  const actionCol = rest.find((column) => column.narrow === "action");
  const bodyCols = rest.filter((column) => column.narrow !== "action");
  const supporting = bodyCols.filter((column) => column.narrow === "supporting");
  const status = bodyCols.filter((column) => column.narrow !== "supporting");
  const result: TableColumn<T>[] = [{
    key: first.key, header: first.header,
    renderCell: (row: T) => (
      <TightStack>
        {first.renderCell(row, true)}
        {supporting.length > 0 && <InlineFacts items={pieces(supporting, row)} />}
        {status.length > 0 && <InlineFacts items={pieces(status, row)} />}
      </TightStack>
    ),
  }];
  if (actionCol) {
    result.push({
      key: actionCol.key,
      header: actionCol.header,
      width: actionCol.width ?? pixel(56),
      align: "end",
      renderCell: (row: T) => actionCol.renderCell(row, true),
    });
  }
  return result;
}

function pieces<T extends Record<string, unknown>>(columns: Column<T>[], row: T): ReactNode[] {
  return columns.flatMap((column) => column.renderPieces?.(row) ?? [column.renderCell(row, true)]).filter(Boolean);
}

/** A missing list while the readiness it lists is read: its heading and rows in the same place, so nothing moves. */
export function MissingListSkeleton({ part }: { part: MissingPart }) {
  return (
    <Region title={MISSING_TITLES[part]} level={2} headingId="framework-missing-heading">
      <RegionSkeleton label={`Loading ${MISSING_TITLES[part].toLowerCase()}`} rows={3} />
    </Region>
  );
}

/** Exactly the items one readiness part is missing, from the same answer as the figure above it. */
export function MissingList({
  pack,
  part,
  readiness,
  requirements = [],
  canOpenControls = true,
  peekedControlId,
  onClose,
  onOpenControl,
  onMapRequirement,
  onLinkPolicy,
  onAddStarter,
}: {
  pack: PackKey;
  part: MissingPart;
  readiness: FrameworkReadiness;
  requirements?: readonly Requirement[];
  canOpenControls?: boolean;
  peekedControlId?: string;
  onClose: () => void;
  onOpenControl?: (controlId: string, options?: { tab?: ControlTab }) => void;
  onMapRequirement?: (requirementIdentifier: string) => void;
  onLinkPolicy?: (controlId: string) => void;
  onAddStarter?: () => void;
}) {
  const isNarrow = useIsNarrow();
  const openControlPeek = canOpenControls && !isNarrow ? onOpenControl : undefined;
  useEffect(() => {
    if (!isNarrow) return;
    document.getElementById("framework-missing-heading")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [isNarrow, part]);

  const requirementMap = new Map(requirements.map((item) => [item.identifier, item]));
  const title = MISSING_TITLES[part];
  const close = <Button label="Show requirements" variant="secondary" onClick={onClose} />;
  const counted = part === "requirements" ? readiness.figure.applicable : {
    controls: readiness.controls, checks: readiness.checks, policies: readiness.policies, documents: readiness.evidenceDocuments,
  }[part].total;
  const empty = counted === 0
    ? <EmptyState title="Nothing to count yet" headingLevel={3} isCompact description={NOTHING_COUNTED[part]} />
    : <EmptyState title="Nothing missing" headingLevel={3} isCompact description="Every item this part counts is in place." />;
  const table = (() => {
    switch (part) {
      case "requirements": {
        const cols: Column<RequirementRow>[] = [
          {
            key: "identifier", header: "Requirement",
            renderCell: (row) => (
              <Text>
                <Link href={packHref(pack, row.identifier, undefined, null)} color="inherit">
                  <MachineText as="span">{row.identifier}</MachineText> {row.title}
                </Link>
              </Text>
            ),
          },
          {
            key: "reason", header: "Blocker", narrow: "supporting",
            renderCell: (row, isNarrowCell) => (
              <TightStack>
                {requirementBlockerReasons(row, readiness, requirementMap).map((reason) => (
                  <Text key={reason} type={isNarrowCell ? "supporting" : undefined} color="secondary">
                    {reason}
                  </Text>
                ))}
              </TightStack>
            ),
            renderPieces: (row) => requirementBlockerReasons(row, readiness, requirementMap),
          },
          { key: "state", header: "Readiness", renderCell: (row, isNarrowCell) => <ReadinessText state={row.state} size={isNarrowCell ? "supporting" : undefined} /> },
          ...(onMapRequirement ? [{
            key: "action", header: <VisuallyHidden>Actions</VisuallyHidden>, width: pixel(56), align: "end" as const, narrow: "action" as const,
            renderCell: (row: RequirementRow) => (
              <RowHoverActions>
                <MoreMenu
                  label={`Actions for ${row.identifier}`}
                  alignment="end"
                  items={[{ label: "Map control", onClick: () => onMapRequirement(row.identifier) }]}
                />
              </RowHoverActions>
            ),
          }] : []),
        ];
        return (
          <RegisterTable<RequirementRow>
            kind="records"
            aria-labelledby="framework-missing-heading"
            data={readiness.requirements.map((row) => ({ ...row, key: row.identifier }))}
            idKey="key"
            emptyState={empty}
            columns={wideColumns(cols)}
            narrowColumns={narrowColumns(cols)}
          />
        );
      }
      case "controls": {
        const cols: Column<ControlRow>[] = [
          {
            key: "title", header: "Control",
            renderCell: (row) => (
              <ControlLink
                id={row.controlId}
                title={row.title}
                canOpenControls={canOpenControls}
                isCurrent={!isNarrow && peekedControlId === row.controlId}
                onOpenControl={openControlPeek}
              />
            ),
          },
          { key: "owner", header: "Owner", narrow: "supporting", renderCell: (row, isNarrowCell) => <Person person={row.owner} inline size={isNarrowCell ? "supporting" : undefined} /> },
          {
            key: "freshness", header: "Evidence",
            renderCell: (row) => (
              <TightStack>
                {row.evidenceNotDefined
                  ? <StatusMark form="attention" label="Evidence not defined" />
                  : <FreshnessText state={row.freshness.state} date={row.freshness.date} />}
                <DocumentsNotCollectedText count={row.documentsNotCollected} />
              </TightStack>
            ),
            renderPieces: (row) => [
              row.evidenceNotDefined
                ? <StatusMark key="freshness" form="attention" label="Evidence not defined" size="supporting" />
                : <FreshnessText key="freshness" state={row.freshness.state} date={row.freshness.date} size="supporting" />,
              row.documentsNotCollected > 0 && <DocumentsNotCollectedText key="documents" count={row.documentsNotCollected} size="supporting" />,
            ],
          },
          { key: "requirements", header: "Requirements", renderCell: (row, isNarrowCell) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={isNarrowCell} /> },
          ...(canOpenControls ? [{
            key: "action", header: <VisuallyHidden>Actions</VisuallyHidden>, width: pixel(56), align: "end" as const, narrow: "action" as const,
            renderCell: (row: ControlRow) => (
              <RowHoverActions>
                <MoreMenu
                  label={`Actions for ${row.title}`}
                  alignment="end"
                  items={[{ label: "Open evidence", href: controlRecordHref(row.controlId, { tab: "evidence" }) }]}
                />
              </RowHoverActions>
            ),
          }] : []),
        ];
        return (
          <RegisterTable<ControlRow>
            kind="records"
            aria-labelledby="framework-missing-heading"
            data={readiness.controls.missing.map((row) => ({ ...row, key: row.controlId }))}
            idKey="key"
            emptyState={empty}
            columns={wideColumns(cols)}
            narrowColumns={narrowColumns(cols)}
          />
        );
      }
      case "checks": {
        const cols: Column<CheckRow>[] = [
          {
            key: "title", header: "Check", width: proportional(2.0, { minWidth: 0 }),
            renderCell: (row) => <Text dir="auto"><Link href={evidenceHref(row.checkId)} color="inherit">{row.title}</Link></Text>,
          },
          {
            key: "control", header: "Control", width: proportional(2.2, { minWidth: 0 }), narrow: "supporting",
            renderCell: (row, isNarrowCell) => (
              <ControlLink
                id={row.controlId}
                title={row.controlTitle}
                supporting={isNarrowCell}
                canOpenControls={canOpenControls}
                isCurrent={!isNarrow && peekedControlId === row.controlId}
                onOpenControl={openControlPeek}
              />
            ),
          },
          {
            // A passed check whose custom rule is not reported does not count as passing, and says why.
            key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH),
            renderCell: (row) => (
              <TightStack>
                <CheckResultBadge result={row.result} />
                {row.notReported && <LifecycleText kind="custom_rule" state="not_reported" />}
              </TightStack>
            ),
            renderPieces: (row) => [
              <CheckResultBadge key="result" result={row.result} size="supporting" />,
              row.notReported && <LifecycleText key="reported" kind="custom_rule" state="not_reported" size="supporting" />,
            ],
          },
          {
            // A check a script reported says so beside when it was checked, as a control's linked evidence does.
            key: "checkedAt", header: "Checked", width: proportional(1.5, { minWidth: 0 }), narrow: "supporting",
            renderCell: (row) => row.selfReported ? (
              <TightStack>
                <Text><DateText value={row.checkedAt} withTime /></Text>
                <Text type="supporting" color="secondary">{SELF_REPORTED}</Text>
              </TightStack>
            ) : <Text><DateText value={row.checkedAt} withTime /></Text>,
            renderPieces: (row) => [
              <DateText key="checked" value={row.checkedAt} withTime />,
              row.selfReported && SELF_REPORTED,
            ],
          },
          {
            key: "requirements", header: "Requirements", width: proportional(1.5, { minWidth: 0 }),
            renderCell: (row, isNarrowCell) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={isNarrowCell} />,
          },
        ];
        return (
          <RegisterTable<CheckRow>
            kind="log"
            aria-labelledby="framework-missing-heading"
            data={readiness.checks.missing.map((row) => ({ ...row, key: `${row.controlId}:${row.checkId}` }))}
            idKey="key"
            emptyState={empty}
            columns={wideColumns(cols)}
            narrowColumns={narrowColumns(cols)}
          />
        );
      }
      case "policies": {
        const hasPolicyAction = readiness.policies.missing.some(
          (row) => (row.state === "no_policy_linked" && Boolean(onLinkPolicy) && Boolean(row.controls[0]))
            || (row.state === "control_not_adopted" && Boolean(onAddStarter)),
        );
        const cols: Column<PolicyRow>[] = [
          {
            key: "title", header: "Policy",
            renderCell: (row) => {
              const displayTitle = row.required ? row.title : row.policy?.title ?? row.title;
              if (row.policy) {
                return (
                  <Text dir="auto">
                    <Link href={policyRecordHref(row.policy.policyId)} color="inherit">{displayTitle}</Link>
                  </Text>
                );
              }
              return <Text dir="auto">{displayTitle}</Text>;
            },
          },
          {
            key: "state", header: "Status",
            renderCell: (row, isNarrowCell) => row.state === "not_in_force" && row.policy
              ? <PolicyStatus state={row.policy.state} revision={row.policy.currentRevision} size={isNarrowCell ? "supporting" : undefined} />
              : <PolicyGapText state={row.state} size={isNarrowCell ? "supporting" : undefined} />,
          },
          {
            key: "controls", header: "Control", narrow: "supporting",
            renderCell: (row, isNarrowCell) => row.controls.length === 0
              ? <Text type="supporting" color="secondary">Starter control not adopted</Text>
              : (
                <Text type={isNarrowCell ? "supporting" : undefined}>
                  {row.controls.map((control, index) => (
                    <Fragment key={control.controlId}>
                      {index > 0 && ", "}
                      {canOpenControls ? (
                        <Link
                          href={controlRecordHref(control.controlId)}
                          type={isNarrowCell ? "inherit" : undefined}
                          color="inherit"
                          aria-current={!isNarrow && peekedControlId === control.controlId ? "true" : undefined}
                          onClick={openControlPeek ? (event) => {
                            if (!isPlainLinkClick(event)) return;
                            event.preventDefault();
                            openControlPeek(control.controlId, { tab: "mappings" });
                          } : undefined}
                        >
                          {control.title}
                        </Link>
                      ) : control.title}
                    </Fragment>
                  ))}
                </Text>
              ),
          },
          { key: "requirements", header: "Requirements", renderCell: (row, isNarrowCell) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={isNarrowCell} /> },
          ...(hasPolicyAction ? [{
            key: "action", header: <VisuallyHidden>Actions</VisuallyHidden>, width: pixel(56), align: "end" as const, narrow: "action" as const,
            renderCell: (row: PolicyRow) => {
              const items: { label: string; onClick: () => void }[] = [];
              if (row.state === "no_policy_linked" && onLinkPolicy && row.controls[0]) {
                items.push({ label: "Link policy", onClick: () => onLinkPolicy(row.controls[0]!.controlId) });
              }
              if (row.state === "control_not_adopted" && onAddStarter) {
                items.push({ label: "Add starter control", onClick: onAddStarter });
              }
              if (items.length === 0) return null;
              return (
                <RowHoverActions>
                  <MoreMenu label={`Actions for ${row.title}`} alignment="end" items={items} />
                </RowHoverActions>
              );
            },
          }] : []),
        ];
        return (
          <RegisterTable<PolicyRow>
            kind="records"
            aria-labelledby="framework-missing-heading"
            data={readiness.policies.missing.map((row) => ({
              ...row, key: `${row.required ? "required" : "linked"}:${row.title}:${row.policy?.policyId ?? ""}`,
            }))}
            idKey="key"
            emptyState={empty}
            columns={wideColumns(cols)}
            narrowColumns={narrowColumns(cols)}
          />
        );
      }
      case "documents": {
        const cols: Column<DocumentRow>[] = [
          {
            key: "name", header: "Evidence item",
            renderCell: (row) => (
              <Text dir="auto">
                {canOpenControls ? (
                  <Link href={controlRecordHref(row.controlId, { tab: "evidence" })} color="inherit">
                    {row.name}
                  </Link>
                ) : row.name}
              </Text>
            ),
          },
          {
            key: "control", header: "Control", narrow: "supporting",
            renderCell: (row, isNarrowCell) => (
              <ControlLink
                id={row.controlId}
                title={row.controlTitle}
                supporting={isNarrowCell}
                canOpenControls={canOpenControls}
                isCurrent={!isNarrow && peekedControlId === row.controlId}
                onOpenControl={openControlPeek}
              />
            ),
          },
          { key: "state", header: "State", renderCell: (row, isNarrowCell) => <EvidenceItemStateText state={row.state} required evidenceOn={row.evidenceOn} dueOn={row.dueOn} size={isNarrowCell ? "supporting" : undefined} /> },
          { key: "requirements", header: "Requirements", renderCell: (row, isNarrowCell) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={isNarrowCell} /> },
        ];
        return (
          <RegisterTable<DocumentRow>
            kind="records"
            aria-labelledby="framework-missing-heading"
            data={readiness.evidenceDocuments.missing.map((row) => ({ ...row, key: row.itemId }))}
            idKey="key"
            emptyState={empty}
            columns={wideColumns(cols)}
            narrowColumns={narrowColumns(cols)}
          />
        );
      }
    }
  })();
  return (
    <Region title={title} level={2} headingId="framework-missing-heading" actions={close}>
      {table}
    </Region>
  );
}
