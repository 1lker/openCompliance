import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ReactNode } from "react";
import { controlHref } from "../controls/links";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { evidenceHref } from "../overview-workflow/workflowState";
import PolicyStatus from "../policies/PolicyStatus";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { formatDate } from "../ui/format";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { DocumentsNotCollectedText } from "../ui/status/DocumentsNotCollectedText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { PeriodCoverageText } from "../ui/status/PeriodCoverageText";
import { PolicyGapText } from "../ui/status/PolicyGapText";
import { ReadinessText } from "../ui/status/ReadinessText";
import type { StatusTextSize } from "../ui/status/StatusMark";
import { packHref } from "./pack-display";
import type { AuditPeriod, ControlPeriods, FrameworkReadiness, PackKey, ReadinessFigure, ReadinessReading } from "./transport";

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

/** The one rule, as the page states it under its readiness heading. */
export const READINESS_RULE = "A requirement is met when at least one applicable control is mapped to it, each one has "
  + "current evidence and its required evidence documents collected, every pinned check passed, and every policy it needs "
  + "is in force: the policies this framework requires for it and those linked to its controls. A passed check of a "
  + "custom rule counts only while the rule has a result within its cadence. "
  + "Evidence or a document due soon still counts as met and is counted as due soon; stale evidence is not met. "
  + "A policy required only while its control applies drops out when that control is excluded. "
  + "A requirement whose mapped controls are all excluded is not applicable and is not counted.";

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

const PART_LABELS = ["Controls with current evidence", "Checks passing", "Policies in force", "Evidence documents collected"] as const;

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
    <Link href={missingHref(pack, part, period)} hasUnderline={!current} label={label} type={type} aria-current={current ? "true" : undefined}
      color={current ? "primary" : undefined} weight={current ? "semibold" : undefined}>
      {children}
    </Link>
  );
}

/** A count with its total and no percent sign, linked to the list of what it is missing. */
function PartLink({ pack, period, part, active, met, total, label }: {
  pack: PackKey;
  period: string | null;
  part: MissingPart;
  active?: MissingPart;
  met: number;
  total: number;
  label: string;
}) {
  return (
    <MissingLink pack={pack} period={period} part={part} active={active} label={`${label}: ${met} of ${total}`}>
      <Text type="body" hasTabularNumbers weight={part === active ? "semibold" : undefined}>{`${met} of ${total}`}</Text>
    </MissingLink>
  );
}

/** The selector's value for today's figure: never an audit period's ID, which is letters, digits, `-` and `_`. */
const TODAY = "@today";

/**
 * Reads the figure today or as of one closed audit period's last day. Each period is named with that day: the
 * period's last day for an operating period, the as-of date for a point-in-time engagement.
 */
function PeriodSelector({ periods, period, narrow, onReadOn }: {
  periods: AuditPeriod[];
  period: string | null;
  narrow: boolean;
  onReadOn: (period: string | null) => void;
}) {
  const options = [
    { value: TODAY, label: "Today" },
    ...periods.map((entry) => ({ value: entry.engagementId, label: `${entry.title} · ${formatDate(entry.lastDay)}` })),
  ];
  return (
    <Selector label="Audit period" isLabelHidden variant="secondary" value={period ?? TODAY} options={options}
      width={narrow ? "100%" : undefined} onChange={(value) => onReadOn(value === TODAY ? null : value)} />
  );
}

/**
 * The framework page's readiness: the one figure, how the rest of the requirements stand, and the four parts, each
 * linked to what it is missing. The rule it counts by is written under the heading. A framework with closed audit
 * periods reads the figure as of one of their last days, labelled with that date; nothing recorded after it counts.
 */
export function ReadinessSummary({ pack, reading, periods, period, periodUnavailable, failed, active, narrow, onRetry, onReadOn }: {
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
  /** Below 768 px the four parts stack, each value beside its label. */
  narrow: boolean;
  onRetry: () => void;
  onReadOn: (period: string | null) => void;
}) {
  const orientation = narrow ? "vertical" : "horizontal";
  const readiness = reading?.readiness;
  // The selector waits for the closed periods, and a period that is not one of them offers today's figure instead.
  const selector = periods.length > 0 && !periodUnavailable
    ? <PeriodSelector periods={periods} period={period} narrow={narrow} onReadOn={onReadOn} />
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
        <Banner status="error" role="alert" title={<Heading level={3}>Could not load readiness.</Heading>}
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      ) : (
        <VStack gap={3} aria-busy="true" aria-label="Loading readiness">
          <VStack gap={1}>
            <Skeleton height="var(--spacing-5)" width="40%" />
            <Skeleton height="var(--spacing-4)" width="25%" />
          </VStack>
          <MetadataList orientation={orientation} aria-label="Readiness parts">
            {PART_LABELS.map((label) => (
              <MetadataListItem key={label} label={label}><Skeleton height="var(--spacing-5)" width="100%" /></MetadataListItem>
            ))}
          </MetadataList>
        </VStack>
      );
    }
    const { figure } = readiness;
    const unmet = figure.notMet;
    const breakdown = [
      figure.notMet > 0 && `${figure.notMet} not met`,
      figure.notApplicable > 0 && `${figure.notApplicable} not applicable, not counted`,
    ].filter((piece): piece is string => Boolean(piece));
    return (
      <VStack gap={3}>
        <VStack gap={1}>
          <Text type="body" weight="semibold" hasTabularNumbers>{readinessWords(figure, "long")}</Text>
          {breakdown.length > 0 && (
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {breakdown.map((piece, index) => <Fragment key={piece}>{index > 0 && " · "}{piece}</Fragment>)}
              {unmet > 0 && <>{" · "}<MissingLink pack={pack} period={period} part="requirements" active={active} type="inherit">Requirements not met</MissingLink></>}
            </Text>
          )}
        </VStack>
        <MetadataList orientation={orientation} aria-label="Readiness parts">
          <MetadataListItem label="Controls with current evidence">
            <PartLink pack={pack} period={period} part="controls" active={active} label="Controls with current evidence" {...readiness.controls} />
          </MetadataListItem>
          <MetadataListItem label="Checks passing">
            <PartLink pack={pack} period={period} part="checks" active={active} label="Checks passing" {...readiness.checks} />
          </MetadataListItem>
          <MetadataListItem label="Policies in force">
            <PartLink pack={pack} period={period} part="policies" active={active} label="Policies in force" {...readiness.policies} />
          </MetadataListItem>
          <MetadataListItem label="Evidence documents collected">
            <PartLink pack={pack} period={period} part="documents" active={active} label="Evidence documents collected" {...readiness.evidenceDocuments} />
          </MetadataListItem>
        </MetadataList>
      </VStack>
    );
  };
  const asOf = !reading || periodUnavailable ? undefined
    : reading.period ? <>As of <DateText value={reading.readiness.judgedOn} /></>
      : <>As of <DateText value={reading.readiness.asOf} withTime /></>;
  return (
    <Region title="Readiness" level={2} headingId="framework-readiness-heading" description={READINESS_RULE}
      meta={asOf} actions={narrow ? undefined : selector}>
      {narrow && selector}
      {body()}
    </Region>
  );
}

/** A schedule period's dates and whether evidence covered it, as the facts of one line. */
function SchedulePeriods({ periods }: { periods: ControlPeriods["periods"] }) {
  return (
    <VStack as="ul" gap={1} className="framework-schedule-periods">
      {periods.map((entry) => (
        <li key={entry.start}>
          <Text type="body" className="oc-facts-line">
            <Fact><span><DateText value={entry.start} /> – <DateText value={entry.end} /></span></Fact>
            <Fact><PeriodCoverageText state={entry.state} /></Fact>
          </Text>
        </li>
      ))}
    </VStack>
  );
}

type ControlPeriodsRow = Keyed<ControlPeriods>;

/**
 * For an operating period (a Type 2 examination): each applicable mapped control with recurring evidence, and each
 * period of its schedule inside the audit period with whether evidence covered it by the audit period's last day. It is
 * DESIGN.md pattern 15 in its list form at every width: the controls' schedules differ, so they share no columns.
 */
export function EvidencePeriods({ period, controls, narrow }: {
  period: AuditPeriod;
  controls: ControlPeriods[];
  narrow: boolean;
}) {
  const range = period.startsOn ? <><DateText value={period.startsOn} /> – <DateText value={period.lastDay} /></> : undefined;
  const control = (row: ControlPeriodsRow) => <ControlLink id={row.controlId} title={row.title} />;
  return (
    <Region title="Evidence by period" level={2} headingId="framework-evidence-periods-heading" meta={range}>
      <VStack className="oc-whole-times">
        <Table aria-labelledby="framework-evidence-periods-heading" data={controls.map((row) => ({ ...row, key: row.controlId }))}
          idKey="key" density="compact" dividers="rows" hasHover verticalAlign="top"
          emptyState={<EmptyState title="No recurring evidence" isCompact headingLevel={3}
            description="No applicable mapped control asks for evidence on a schedule. Set how often a control needs evidence to see its periods here." />}
          columns={narrow ? [{
            key: "control", header: "Control",
            renderCell: (row) => <VStack gap={1}>{control(row)}<SchedulePeriods periods={row.periods} /></VStack>,
          }] : [
            { key: "control", header: "Control", width: proportional(2), renderCell: control },
            { key: "periods", header: "Periods", width: proportional(3), renderCell: (row) => <SchedulePeriods periods={row.periods} /> },
          ]} />
      </VStack>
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
    <Text type={supporting ? "supporting" : "body"}>
      {identifiers.map((identifier, index) => (
        <Fragment key={identifier}>
          {index > 0 && ", "}
          <Link href={packHref(pack, identifier, undefined, null)} type={supporting ? "inherit" : undefined} hasUnderline>
            <span className="framework-mono">{identifier}</span>
          </Link>
        </Fragment>
      ))}
    </Text>
  );
}

function ControlLink({ id, title, supporting = false }: { id: string; title: string; supporting?: boolean }) {
  return (
    <Text type={supporting ? "supporting" : "body"}>
      <Link href={controlHref(id)} type={supporting ? "inherit" : undefined} hasUnderline>{title}</Link>
    </Text>
  );
}

type Column<T> = {
  key: string;
  header: string;
  width?: ReturnType<typeof pixel>;
  /** Where the column goes on a narrow row: the supporting line under the title, or the status line under that. */
  narrow?: "supporting" | "status";
  renderCell: (row: T) => ReactNode;
  /** The cell as separate pieces on a narrow row's line, when it stacks more than one fact. */
  renderPieces?: (row: T) => ReactNode[];
};
type Keyed<T> = T & { key: string };
type RequirementRow = Keyed<FrameworkReadiness["requirements"][number]>;
type ControlRow = Keyed<FrameworkReadiness["controls"]["missing"][number]>;
type CheckRow = Keyed<FrameworkReadiness["checks"]["missing"][number]>;
type PolicyRow = Keyed<FrameworkReadiness["policies"]["missing"][number]>;
type DocumentRow = Keyed<FrameworkReadiness["evidenceDocuments"]["missing"][number]>;

/** Cells as the facts of one supporting line, wrapping when the line is full. */
function Line({ children }: { children: ReactNode[] }) {
  return (
    <Text type="supporting" color="secondary" className="oc-facts-line">
      {children.map((child, index) => <Fact key={index}>{child}</Fact>)}
    </Text>
  );
}

/**
 * On a narrow screen a row is three layers at most (DESIGN.md 4.3): the first column as its title, the supporting
 * columns on one line, then its status with the requirements it touches. The list never scrolls sideways.
 */
function stacked<T>(columns: Column<T>[], narrow: boolean): Column<T>[] {
  const [first, ...rest] = columns;
  if (!narrow || !first) return columns;
  const supporting = rest.filter((column) => column.narrow === "supporting");
  const status = rest.filter((column) => column.narrow !== "supporting");
  return [{
    key: first.key, header: first.header,
    renderCell: (row: T) => (
      <VStack gap={1}>
        {first.renderCell(row)}
        {supporting.length > 0 && <Line>{pieces(supporting, row)}</Line>}
        {status.length > 0 && <Line>{pieces(status, row)}</Line>}
      </VStack>
    ),
  }];
}

function pieces<T>(columns: Column<T>[], row: T): ReactNode[] {
  return columns.flatMap((column) => column.renderPieces?.(row) ?? [column.renderCell(row)]).filter(Boolean);
}

/** A missing list while the readiness it lists is read: its heading and rows in the same place, so nothing moves. */
export function MissingListSkeleton({ part }: { part: MissingPart }) {
  return (
    <Region title={MISSING_TITLES[part]} level={2} headingId="framework-missing-heading">
      <VStack gap={3} aria-busy="true" aria-label={`Loading ${MISSING_TITLES[part].toLowerCase()}`}>
        {[0, 1, 2].map((row) => <Skeleton key={row} height="var(--spacing-6)" width="100%" />)}
      </VStack>
    </Region>
  );
}

/** Exactly the items one readiness part is missing, from the same answer as the figure above it. */
export function MissingList({ pack, part, readiness, narrow, onClose }: {
  pack: PackKey;
  part: MissingPart;
  readiness: FrameworkReadiness;
  narrow: boolean;
  onClose: () => void;
}) {
  const title = MISSING_TITLES[part];
  const statusSize: StatusTextSize | undefined = narrow ? "supporting" : undefined;
  const close = <Button label="Show requirements" variant="secondary" width={narrow ? "100%" : undefined} onClick={onClose} />;
  const counted = part === "requirements" ? readiness.figure.applicable : {
    controls: readiness.controls, checks: readiness.checks, policies: readiness.policies, documents: readiness.evidenceDocuments,
  }[part].total;
  const empty = counted === 0
    ? <EmptyState title="Nothing to count yet" headingLevel={3} isCompact description={NOTHING_COUNTED[part]} />
    : <EmptyState title="Nothing missing" headingLevel={3} isCompact description="Every item this part counts is in place." />;
  const table = (() => {
    switch (part) {
      case "requirements":
        return (
          <Table aria-labelledby="framework-missing-heading" data={readiness.requirements.map((row) => ({ ...row, key: row.identifier }))}
            idKey="key" density="compact" dividers="rows" hasHover verticalAlign="middle" emptyState={empty}
            columns={stacked<RequirementRow>([
              {
                key: "identifier", header: "Requirement",
                renderCell: (row) => (
                  <Text type="body">
                    <Link href={packHref(pack, row.identifier, undefined, null)} hasUnderline>
                      <span className="framework-mono">{row.identifier}</span> {row.title}
                    </Link>
                  </Text>
                ),
              },
              { key: "state", header: "Readiness", renderCell: (row) => <ReadinessText state={row.state} size={statusSize} /> },
            ], narrow)} />
        );
      case "controls":
        return (
          <Table aria-labelledby="framework-missing-heading" data={readiness.controls.missing.map((row) => ({ ...row, key: row.controlId }))}
            idKey="key" density="compact" dividers="rows" hasHover verticalAlign="middle" emptyState={empty}
            columns={stacked<ControlRow>([
              { key: "title", header: "Control", renderCell: (row) => <ControlLink id={row.controlId} title={row.title} /> },
              { key: "owner", header: "Owner", narrow: "supporting", renderCell: (row) => <Person person={row.owner} inline size={statusSize} /> },
              {
                key: "freshness", header: "Evidence",
                renderCell: (row) => (
                  <VStack gap={0.5}>
                    <FreshnessText state={row.freshness.state} date={row.freshness.date} />
                    <DocumentsNotCollectedText count={row.documentsNotCollected} />
                  </VStack>
                ),
                renderPieces: (row) => [
                  <FreshnessText key="freshness" state={row.freshness.state} date={row.freshness.date} size="supporting" />,
                  row.documentsNotCollected > 0 && <DocumentsNotCollectedText key="documents" count={row.documentsNotCollected} size="supporting" />,
                ],
              },
              { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={narrow} /> },
            ], narrow)} />
        );
      case "checks":
        return (
          <VStack className="oc-whole-times">
            <Table aria-labelledby="framework-missing-heading" data={readiness.checks.missing.map((row) => ({ ...row, key: `${row.controlId}:${row.checkId}` }))}
              idKey="key" density="compact" dividers="rows" hasHover verticalAlign="middle" emptyState={empty}
              columns={stacked<CheckRow>([
                {
                  key: "title", header: "Check",
                  renderCell: (row) => <Text type="body" dir="auto"><Link href={evidenceHref(row.checkId)} hasUnderline>{row.title}</Link></Text>,
                },
                { key: "control", header: "Control", narrow: "supporting", renderCell: (row) => <ControlLink id={row.controlId} title={row.controlTitle} supporting={narrow} /> },
                {
                  // A passed check whose custom rule is not reported does not count as passing, and says why.
                  key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH),
                  renderCell: (row) => (
                    <VStack gap={0.5}>
                      <CheckResultBadge result={row.result} />
                      {row.notReported && <LifecycleText kind="custom_rule" state="not_reported" />}
                    </VStack>
                  ),
                  renderPieces: (row) => [
                    <CheckResultBadge key="result" result={row.result} size="supporting" />,
                    row.notReported && <LifecycleText key="reported" kind="custom_rule" state="not_reported" size="supporting" />,
                  ],
                },
                {
                  // A check a script reported says so beside when it was checked, as a control's linked evidence does.
                  key: "checkedAt", header: "Checked", narrow: "supporting",
                  renderCell: (row) => row.selfReported ? (
                    <Text type="body" className="oc-facts-line">
                      <Fact><DateText value={row.checkedAt} withTime /></Fact>
                      <Fact>{SELF_REPORTED}</Fact>
                    </Text>
                  ) : <Text type="body"><DateText value={row.checkedAt} withTime /></Text>,
                  renderPieces: (row) => [
                    <DateText key="checked" value={row.checkedAt} withTime />,
                    row.selfReported && SELF_REPORTED,
                  ],
                },
                { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={narrow} /> },
              ], narrow)} />
          </VStack>
        );
      case "policies":
        return (
          <Table aria-labelledby="framework-missing-heading" data={readiness.policies.missing.map((row) => ({
            ...row, key: `${row.required ? "required" : "linked"}:${row.title}:${row.policy?.policyId ?? ""}`,
          }))} idKey="key" density="compact" dividers="rows" hasHover verticalAlign="middle" emptyState={empty}
            columns={stacked<PolicyRow>([
              {
                key: "title", header: "Policy",
                renderCell: (row) => <Text type="body" dir="auto">{row.required ? row.title : row.policy?.title ?? row.title}</Text>,
              },
              {
                key: "state", header: "Status",
                renderCell: (row) => row.state === "not_in_force" && row.policy
                  ? <PolicyStatus state={row.policy.state} revision={row.policy.currentRevision} size={statusSize} />
                  : <PolicyGapText state={row.state} size={statusSize} />,
              },
              {
                key: "controls", header: "Control", narrow: "supporting",
                renderCell: (row) => row.controls.length === 0
                  ? <Text type="supporting" color="secondary">Starter control not adopted</Text>
                  : (
                    <Text type={narrow ? "supporting" : "body"}>
                      {row.controls.map((control, index) => (
                        <Fragment key={control.controlId}>
                          {index > 0 && ", "}
                          <Link href={controlHref(control.controlId)} type={narrow ? "inherit" : undefined} hasUnderline>{control.title}</Link>
                        </Fragment>
                      ))}
                    </Text>
                  ),
              },
              { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={narrow} /> },
            ], narrow)} />
        );
      case "documents":
        return (
          <Table aria-labelledby="framework-missing-heading" data={readiness.evidenceDocuments.missing.map((row) => ({ ...row, key: row.itemId }))}
            idKey="key" density="compact" dividers="rows" hasHover verticalAlign="middle" emptyState={empty}
            columns={stacked<DocumentRow>([
              { key: "name", header: "Evidence item", renderCell: (row) => <Text type="body" dir="auto">{row.name}</Text> },
              { key: "control", header: "Control", narrow: "supporting", renderCell: (row) => <ControlLink id={row.controlId} title={row.controlTitle} supporting={narrow} /> },
              { key: "state", header: "State", renderCell: (row) => <EvidenceItemStateText state={row.state} required evidenceOn={row.evidenceOn} dueOn={row.dueOn} size={statusSize} /> },
              { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={narrow} /> },
            ], narrow)} />
        );
    }
  })();
  return (
    <Region title={title} level={2} headingId="framework-missing-heading" actions={narrow ? undefined : close}>
      {narrow && close}
      {table}
    </Region>
  );
}
