import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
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
  CommaList,
  ContentStack,
  DividerRows,
  EmptyState,
  Facts,
  InlineFacts,
  PageFailure,
  ProgressFigure,
  Region,
  RegisterTable,
  RequirementCode,
  RowHoverActions,
  TightStack,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { DocumentsNotCollectedText } from "../ui/status/DocumentsNotCollectedText";
import { FreshnessText } from "../ui/status/FreshnessText";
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
 * The readiness figure as words, never a percentage without its count: `77% · 24 of 31` where a bar does not fit (the
 * audit's peek), and `77% ready · 24 of 31 requirements met · 5 due soon` as the accessible
 * name of a tile that draws the bar (Home).
 */
export function readinessWords(figure: ReadinessFigure, length: "long" | "short") {
  if (figure.percent === null || figure.percent === undefined) return translate("noRequirementApplies");
  if (length === "short") return translate("percentageOfTotal", { value: figure.percent, second: figure.met, third: figure.applicable });
  const dueSoon = figure.dueSoon > 0 ? translate("dueSoonSuffix", { value: figure.dueSoon }) : "";
  return translate("readinessSummary", { value: figure.percent, second: figure.met, third: figure.applicable, fourth: dueSoon });
}

/**
 * An active framework's readiness as one labelled bar with its percentage and count ("0% · 0 of 33"): Home's framework
 * tile, the framework list's cards and the framework peek all draw it through this, so the figure reads alike everywhere.
 * `isLabelHidden` keeps the label for screen readers only, for a figure under the framework's own name (Home's lines).
 */
export function ReadinessFigure({ figure, isLabelHidden }: { figure: ReadinessFigure; isLabelHidden?: boolean }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <ProgressFigure
      label={t("readiness")}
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
    <Text key="count" type="supporting" color="secondary" hasTabularNumbers>{translate("partOfTotal", { value: figure.met, second: figure.applicable })}</Text>,
  ];
}

/** The one rule, kept short so the readiness header stays scannable. */
export const READINESS_RULE =
  translate("metWhenMappedControlsHaveCurrentEvidencePassing");

const MISSING_TITLES: Record<MissingPart, string> = {
  get requirements() { return translate("requirementsNotMet"); },
  get controls() { return translate("controlsWithoutCurrentEvidence"); },
  get checks() { return translate("checksNotPassing"); },
  get policies() { return translate("policiesNotInForce"); },
  get documents() { return translate("evidenceDocumentsNotCollected"); },
};

/** What to do when a part counts nothing at all. */
const NOTHING_COUNTED: Record<MissingPart, string> = {
  get requirements() { return translate("everyControlMappedToThisFrameworkIsExcluded"); },
  get controls() { return translate("noApplicableControlIsMappedMapAControl"); },
  get checks() { return translate("noCheckIsPinnedToAMappedControl"); },
  get policies() { return translate("thisFrameworkRequiresNoPolicyAndNoneIs"); },
  get documents() { return translate("noMappedControlAsksForAnEvidenceDocument"); },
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
  const { t } = useTranslation("controls-frameworks");
  return (
    <MissingLink pack={pack} period={period} part={part} active={active} label={t("namedRatio", { value: label, second: met, third: formatInlineCount(total) })}>
      <Text hasTabularNumbers weight={part === active ? "semibold" : undefined}>{t("partOfTotal", { value: met, second: formatInlineCount(total) })}</Text>
    </MissingLink>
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
  const { t } = useTranslation("controls-frameworks");
  const options = [
    { value: TODAY, label: t("today") },
    ...periods.map((entry) => ({ value: entry.engagementId, label: `${entry.title} · ${formatDate(entry.lastDay)}` })),
  ];
  return (
    <Selector label={t("auditPeriod")} isLabelHidden variant="secondary" value={period ?? TODAY} options={options}
      onChange={(value) => onReadOn(value === TODAY ? null : value)} />
  );
}

/**
 * The framework page's readiness: the one figure (the bar Home's framework tile draws), how the rest of the requirements
 * stand, and the four parts, each linked to what it is missing. The rule it counts by is written under the heading. A
 * framework with closed audit periods reads the figure as of one of their last days, labelled with that date; nothing
 * recorded after it counts.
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
  const { t } = useTranslation("controls-frameworks");
  const readiness = reading?.readiness;
  // The selector waits for the closed periods, and a period that is not one of them offers today's figure instead.
  const selector = periods.length > 0 && !periodUnavailable
    ? <PeriodSelector periods={periods} period={period} onReadOn={onReadOn} />
    : undefined;
  const body = (): ReactNode => {
    if (periodUnavailable) {
      return (
        <AstryxEmptyState title={t("auditPeriodNotAvailable")} isCompact headingLevel={3}
          description={t("readinessCanBeReadAsOfAClosed")}
          actions={<Button label={t("showTodaySReadiness")} variant="secondary" onClick={() => onReadOn(null)} />} />
      );
    }
    if (!readiness) {
      return failed ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          title={t("couldNotLoadReadiness")}
          onRetry={onRetry}
        />
      ) : (
        <RegionSkeleton label={t("loadingReadiness")} rows={3} />
      );
    }
    const { figure } = readiness;
    const unmet = figure.notMet;
    const unmappedFramework = readiness.controls.total === 0;
    const partItems = [
      {
        part: "controls" as const,
        label: t("controlsWithCurrentEvidence"),
        data: readiness.controls,
      },
      {
        part: "checks" as const,
        label: t("checksPassing"),
        data: readiness.checks,
      },
      {
        part: "policies" as const,
        label: t("policiesInForce"),
        data: readiness.policies,
      },
      {
        part: "documents" as const,
        label: t("evidenceDocumentsCollected"),
        data: readiness.evidenceDocuments,
      },
    ].filter(({ data }) => !unmappedFramework || data.total > 0);
    return (
      <ContentStack>
        <TightStack>
          {figure.percent === null || figure.percent === undefined ? (
            <Text weight="semibold">{t("noRequirementApplies")}</Text>
          ) : (
            <ProgressFigure
              label={t("requirementsMet")}
              value={figure.met}
              max={Math.max(figure.applicable, 1)}
              facts={readinessFigureFacts(figure)}
            />
          )}
          {(figure.dueSoon > 0 || unmet > 0 || figure.notApplicable > 0) && (
            <InlineFacts
              items={[
                figure.dueSoon > 0 && (
                  <Text key="due" as="span" type="supporting" color="secondary" hasTabularNumbers>
                    {t("dueSoonCount", { total: formatInlineCount(figure.dueSoon) })}
                  </Text>
                ),
                figure.notApplicable > 0 && (
                  <Text key="na" as="span" type="supporting" color="secondary" hasTabularNumbers>
                    {t("excludedCount", { total: formatInlineCount(figure.notApplicable) })}
                  </Text>
                ),
                unmet > 0 && (
                  <MissingLink key="unmet" pack={pack} period={period} part="requirements" active={active} type="inherit">
                    {t("requirementsMissingCount", { total: formatInlineCount(unmet) })}
                  </MissingLink>
                ),
              ]}
            />
          )}
        </TightStack>
        {partItems.length > 0 && (
          <Facts
            placement="page"
            aria-label={t("readinessParts")}
            items={partItems.map(({ part, label, data }) => ({
              label,
              value: <PartLink pack={pack} period={period} part={part} active={active} label={label} {...data} />,
            }))}
          />
        )}
      </ContentStack>
    );
  };
  const asOf = !reading || periodUnavailable ? undefined
    : reading.period ? <>{t("asOf")} <DateText value={reading.readiness.judgedOn} /></>
      : <>{t("asOf")} <DateText value={reading.readiness.asOf} withTime /></>;
  return (
    <Region title={t("readiness")} level={2} headingId="framework-readiness-heading" description={READINESS_RULE}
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
  const { t } = useTranslation("controls-frameworks");
  const range = period.startsOn ? <><DateText value={period.startsOn} /> – <DateText value={period.lastDay} /></> : undefined;
  const control = (row: ControlPeriodsRow) => <ControlLink id={row.controlId} title={row.title} canOpenControls={canOpenControls} />;
  return (
    <Region title={t("evidenceByPeriod")} level={2} headingId="framework-evidence-periods-heading" meta={range}>
      <RegisterTable<ControlPeriodsRow>
        kind="log"
        aria-labelledby="framework-evidence-periods-heading"
        data={controls.map((row) => ({ ...row, key: row.controlId }))}
        idKey="key"
        verticalAlign="top"
        emptyState={<EmptyState
          variant="first-use"
          placement="region"
          hint={t("noApplicableMappedControlAsksForEvidenceOn")}
        >
          {t("noRecurringEvidence")}
        </EmptyState>}
        columns={[
          { key: "control", header: t("control"), width: proportional(2), renderCell: control },
          { key: "periods", header: t("periods"), width: proportional(3), renderCell: (row) => <SchedulePeriods periods={row.periods} /> },
        ]}
        narrowColumns={[{
          key: "control", header: t("control"),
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
  const { t } = useTranslation("controls-frameworks");
  if (identifiers.length === 0) return <Text type="supporting" color="secondary">{t("noRequirement")}</Text>;
  return (
    <Text type={supporting ? "supporting" : undefined}>
      <CommaList>
        {identifiers.map((identifier) => (
          <Link key={identifier} href={packHref(pack, identifier, undefined, null)} type={supporting ? "inherit" : undefined} color="inherit">
            <Text as="span" type={supporting ? "supporting" : undefined}><RequirementCode>{identifier}</RequirementCode></Text>
          </Link>
        ))}
      </CommaList>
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
    ? (translate("recordMappedControlsRetired", { count: retired, value: formatInlineCount(retired) }))
    : translate("noControlMapped");
  const req = requirementMap.get(identifier);
  if (req && req.state === "no_control") return [noControl];
  const reasons: string[] = [];
  if (readiness.controls.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push(translate("controlEvidenceMissing"));
  }
  if (readiness.checks.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push(translate("checkNotPassing"));
  }
  if (readiness.evidenceDocuments.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push(translate("evidenceDocumentMissing"));
  }
  if (readiness.policies.missing.some((row) => row.requirements.includes(identifier))) {
    reasons.push(translate("policyNotInForce"));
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
  const { t } = useTranslation("controls-frameworks");
  return (
    <Region title={MISSING_TITLES[part]} level={2} headingId="framework-missing-heading">
      <RegionSkeleton label={t("loading1", { value: MISSING_TITLES[part].toLowerCase() })} rows={3} />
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
  const { t } = useTranslation("controls-frameworks");
  const isNarrow = useIsNarrow();
  const openControlPeek = canOpenControls && !isNarrow ? onOpenControl : undefined;
  useEffect(() => {
    if (!isNarrow) return;
    document.getElementById("framework-missing-heading")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [isNarrow, part]);

  const requirementMap = new Map(requirements.map((item) => [item.identifier, item]));
  const title = MISSING_TITLES[part];
  const close = <Button label={t("showRequirements")} variant="secondary" onClick={onClose} />;
  const counted = part === "requirements" ? readiness.figure.applicable : {
    controls: readiness.controls, checks: readiness.checks, policies: readiness.policies, documents: readiness.evidenceDocuments,
  }[part].total;
  const empty = counted === 0
    ? <EmptyState
      variant="first-use"
      placement="region"
      hint={NOTHING_COUNTED[part]}
    >
      {t("nothingToCountYet")}
    </EmptyState>
    : <EmptyState
      variant="first-use"
      placement="region"
      hint={t("everyItemThisPartCountsIsInPlace")}
    >
      {t("nothingMissing")}
    </EmptyState>;
  const table = (() => {
    switch (part) {
      case "requirements": {
        const cols: Column<RequirementRow>[] = [
          {
            key: "identifier", header: t("requirement"),
            renderCell: (row) => (
              <Text>
                <Link href={packHref(pack, row.identifier, undefined, null)} color="inherit">
                  <RequirementCode>{row.identifier}</RequirementCode> {row.title}
                </Link>
              </Text>
            ),
          },
          {
            key: "reason", header: t("blocker"), narrow: "supporting",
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
          { key: "state", header: t("readiness"), renderCell: (row, isNarrowCell) => <ReadinessText state={row.state} size={isNarrowCell ? "supporting" : undefined} /> },
          ...(onMapRequirement ? [{
            key: "action", header: <VisuallyHidden>{t("actions")}</VisuallyHidden>, width: pixel(56), align: "end" as const, narrow: "action" as const,
            renderCell: (row: RequirementRow) => (
              <RowHoverActions>
                <MoreMenu
                  label={t("actionsFor1", { value: row.identifier })}
                  alignment="end"
                  items={[{ label: t("mapControl"), onClick: () => onMapRequirement(row.identifier) }]}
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
            isOneColumnList
          />
        );
      }
      case "controls": {
        const cols: Column<ControlRow>[] = [
          {
            key: "title", header: t("control"),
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
          { key: "owner", header: t("owner"), narrow: "supporting", renderCell: (row, isNarrowCell) => <Person person={row.owner} inline size={isNarrowCell ? "supporting" : undefined} /> },
          {
            key: "freshness", header: t("evidence"),
            renderCell: (row) => (
              <TightStack>
                {row.evidenceNotDefined
                  ? <StatusMark form="attention" label={t("evidenceNotDefined")} />
                  : <FreshnessText state={row.freshness.state} date={row.freshness.date} />}
                <DocumentsNotCollectedText count={row.documentsNotCollected} />
              </TightStack>
            ),
            renderPieces: (row) => [
              row.evidenceNotDefined
                ? <StatusMark key="freshness" form="attention" label={t("evidenceNotDefined")} size="supporting" />
                : <FreshnessText key="freshness" state={row.freshness.state} date={row.freshness.date} size="supporting" />,
              row.documentsNotCollected > 0 && <DocumentsNotCollectedText key="documents" count={row.documentsNotCollected} size="supporting" />,
            ],
          },
          { key: "requirements", header: t("requirements"), renderCell: (row, isNarrowCell) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={isNarrowCell} /> },
          ...(canOpenControls ? [{
            key: "action", header: <VisuallyHidden>{t("actions")}</VisuallyHidden>, width: pixel(56), align: "end" as const, narrow: "action" as const,
            renderCell: (row: ControlRow) => (
              <RowHoverActions>
                <MoreMenu
                  label={t("actionsFor1", { value: row.title })}
                  alignment="end"
                  items={[{ label: t("openEvidence"), href: controlRecordHref(row.controlId, { tab: "evidence" }) }]}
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
            isOneColumnList
          />
        );
      }
      case "checks": {
        const cols: Column<CheckRow>[] = [
          {
            key: "title", header: t("check"), width: proportional(2.0, { minWidth: 0 }),
            renderCell: (row) => <Text dir="auto"><Link href={evidenceHref(row.checkId)} color="inherit">{row.title}</Link></Text>,
          },
          {
            key: "control", header: t("control"), width: proportional(2.2, { minWidth: 0 }), narrow: "supporting",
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
            key: "result", header: t("result"), width: pixel(CHECK_RESULT_COLUMN_WIDTH),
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
            key: "checkedAt", header: t("checked"), width: proportional(1.5, { minWidth: 0 }), narrow: "supporting",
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
            key: "requirements", header: t("requirements"), width: proportional(1.5, { minWidth: 0 }),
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
            isOneColumnList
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
            key: "title", header: t("policy"),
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
            key: "state", header: t("status"),
            renderCell: (row, isNarrowCell) => row.state === "not_in_force" && row.policy
              ? <PolicyStatus state={row.policy.state} revision={row.policy.currentRevision} size={isNarrowCell ? "supporting" : undefined} />
              : <PolicyGapText state={row.state} size={isNarrowCell ? "supporting" : undefined} />,
          },
          {
            key: "controls", header: t("control"), narrow: "supporting",
            renderCell: (row, isNarrowCell) => row.controls.length === 0
              ? <Text type="supporting" color="secondary">{t("starterControlNotAdopted")}</Text>
              : (
                <Text type={isNarrowCell ? "supporting" : undefined}>
                  <CommaList>
                    {row.controls.map((control) => (
                      <Fragment key={control.controlId}>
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
                  </CommaList>
                </Text>
              ),
          },
          { key: "requirements", header: t("requirements"), renderCell: (row, isNarrowCell) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={isNarrowCell} /> },
          ...(hasPolicyAction ? [{
            key: "action", header: <VisuallyHidden>{t("actions")}</VisuallyHidden>, width: pixel(56), align: "end" as const, narrow: "action" as const,
            renderCell: (row: PolicyRow) => {
              const items: { label: string; onClick: () => void }[] = [];
              if (row.state === "no_policy_linked" && onLinkPolicy && row.controls[0]) {
                items.push({ label: t("linkPolicy"), onClick: () => onLinkPolicy(row.controls[0]!.controlId) });
              }
              if (row.state === "control_not_adopted" && onAddStarter) {
                items.push({ label: t("addStarterControl"), onClick: onAddStarter });
              }
              if (items.length === 0) return null;
              return (
                <RowHoverActions>
                  <MoreMenu label={t("actionsFor1", { value: row.title })} alignment="end" items={items} />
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
            isOneColumnList
          />
        );
      }
      case "documents": {
        const cols: Column<DocumentRow>[] = [
          {
            key: "name", header: t("evidenceItem"),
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
            key: "control", header: t("control"), narrow: "supporting",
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
          { key: "state", header: t("state"), renderCell: (row, isNarrowCell) => <EvidenceItemStateText state={row.state} required evidenceOn={row.evidenceOn} dueOn={row.dueOn} size={isNarrowCell ? "supporting" : undefined} /> },
          { key: "requirements", header: t("requirements"), renderCell: (row, isNarrowCell) => <RequirementCodes pack={pack} identifiers={row.requirements} supporting={isNarrowCell} /> },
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
            isOneColumnList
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
