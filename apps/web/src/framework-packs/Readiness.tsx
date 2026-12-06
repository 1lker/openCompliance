import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, type ReactNode } from "react";
import PolicyStatus from "../policies/PolicyStatus";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { ReadinessText } from "../ui/status/ReadinessText";
import { packHref } from "./pack-display";
import type { FrameworkReadiness, PackKey, ReadinessFigure } from "./transport";

/** The lists a readiness part opens, by their `missing` search value. */
export const MISSING_PARTS = ["requirements", "controls", "checks", "policies", "documents"] as const;
export type MissingPart = (typeof MISSING_PARTS)[number];

export function parseMissingPart(value: string | null): MissingPart | undefined {
  return MISSING_PARTS.find((part) => part === value);
}

/**
 * The readiness figure as words, never a percentage without its count: `77% ready · 24 of 31 requirements met`
 * on the framework page, `77% · 24 of 31` where space is short (the framework list and Home).
 */
export function readinessWords(figure: ReadinessFigure, length: "long" | "short") {
  if (figure.percent === null || figure.percent === undefined) return "No requirement applies";
  return length === "long"
    ? `${figure.percent}% ready · ${figure.met} of ${figure.applicable} requirements met`
    : `${figure.percent}% · ${figure.met} of ${figure.applicable}`;
}

/** The one rule, as the page states it under its readiness heading. */
export const READINESS_RULE = "A requirement is met when every applicable control mapped to it has current evidence, "
  + "no pinned check failed or lacked evidence, and every linked policy is in force. Evidence due soon or stale needs attention. "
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
  policies: "No policy is linked to a mapped control. Link a policy to a control from Policies to count it.",
  documents: "No mapped control asks for an evidence document. Add an evidence item to a control to count it.",
};

function missingHref(pack: PackKey, part: MissingPart) {
  return packHref(pack, undefined, part);
}

const PART_LABELS = ["Controls with current evidence", "Checks passing", "Policies in force", "Evidence documents collected"] as const;

/** A count with its total and no percent sign, linked to the list of what it is missing. */
function PartLink({ pack, part, met, total, label }: { pack: PackKey; part: MissingPart; met: number; total: number; label: string }) {
  return (
    <Link href={missingHref(pack, part)} hasUnderline label={`${label}: ${met} of ${total}`}>
      <Text type="body" hasTabularNumbers>{`${met} of ${total}`}</Text>
    </Link>
  );
}

/**
 * The framework page's readiness: the one figure, how the rest of the requirements stand, and the four parts, each
 * linked to what it is missing. The rule it counts by is written under the heading.
 */
export function ReadinessSummary({ pack, readiness, failed, onRetry }: {
  pack: PackKey;
  readiness: FrameworkReadiness | undefined;
  failed: boolean;
  onRetry: () => void;
}) {
  const body = (): ReactNode => {
    if (!readiness) {
      return failed ? (
        <Banner status="error" role="alert" title="Could not load readiness."
          endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
      ) : (
        <VStack gap={3} aria-busy="true" aria-label="Loading readiness">
          <VStack gap={1}>
            <Skeleton height="var(--spacing-5)" width="40%" />
            <Skeleton height="var(--spacing-4)" width="25%" />
          </VStack>
          <MetadataList orientation="horizontal" aria-label="Readiness parts">
            {PART_LABELS.map((label) => (
              <MetadataListItem key={label} label={label}><Skeleton height="var(--spacing-5)" width="100%" /></MetadataListItem>
            ))}
          </MetadataList>
        </VStack>
      );
    }
    const { figure } = readiness;
    const unmet = figure.needsAttention + figure.notMet;
    const breakdown = [
      figure.needsAttention > 0 && `${figure.needsAttention} ${figure.needsAttention === 1 ? "needs" : "need"} attention`,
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
              {unmet > 0 && <>{" · "}<Link href={missingHref(pack, "requirements")} hasUnderline>Requirements not met</Link></>}
            </Text>
          )}
        </VStack>
        <MetadataList orientation="horizontal" aria-label="Readiness parts">
          <MetadataListItem label="Controls with current evidence">
            <PartLink pack={pack} part="controls" label="Controls with current evidence" {...readiness.controls} />
          </MetadataListItem>
          <MetadataListItem label="Checks passing">
            <PartLink pack={pack} part="checks" label="Checks passing" {...readiness.checks} />
          </MetadataListItem>
          <MetadataListItem label="Policies in force">
            <PartLink pack={pack} part="policies" label="Policies in force" {...readiness.policies} />
          </MetadataListItem>
          <MetadataListItem label="Evidence documents collected">
            <PartLink pack={pack} part="documents" label="Evidence documents collected" {...readiness.evidenceDocuments} />
          </MetadataListItem>
        </MetadataList>
        {failed && (
          <Banner status="error" role="alert" title="Could not refresh readiness."
            description={<>Showing readiness as of <DateText value={readiness.asOf} withTime />.</>}
            endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
        )}
      </VStack>
    );
  };
  return (
    <Region title="Readiness" level={3} headingId="framework-readiness-heading" description={READINESS_RULE}
      meta={readiness ? <>As of <DateText value={readiness.asOf} withTime /></> : undefined}>
      {body()}
    </Region>
  );
}

/** Requirement identifiers, each linked to its requirement in the tree. */
function RequirementCodes({ pack, identifiers }: { pack: PackKey; identifiers: string[] }) {
  if (identifiers.length === 0) return <Text type="supporting" color="secondary">No requirement</Text>;
  return (
    <Text type="body">
      {identifiers.map((identifier, index) => (
        <Fragment key={identifier}>
          {index > 0 && ", "}
          <Link href={packHref(pack, identifier)} hasUnderline><span className="framework-mono">{identifier}</span></Link>
        </Fragment>
      ))}
    </Text>
  );
}

function ControlLink({ id, title }: { id: string; title: string }) {
  return <Text type="body"><Link href={workspaceHref("controls", { control: id })} hasUnderline>{title}</Link></Text>;
}

type Column<T> = { key: string; header: string; renderCell: (row: T) => ReactNode };
type Keyed<T> = T & { key: string };
type RequirementRow = Keyed<FrameworkReadiness["requirements"][number]>;
type ControlRow = Keyed<FrameworkReadiness["controls"]["missing"][number]>;
type CheckRow = Keyed<FrameworkReadiness["checks"]["missing"][number]>;
type PolicyRow = Keyed<FrameworkReadiness["policies"]["missing"][number]>;
type DocumentRow = Keyed<FrameworkReadiness["evidenceDocuments"]["missing"][number]>;

/** On a narrow screen every column stacks under the first one, so the list never scrolls sideways. */
function stacked<T>(columns: Column<T>[], narrow: boolean): Column<T>[] {
  const [first, ...rest] = columns;
  if (!narrow || !first) return columns;
  return [{
    key: first.key, header: first.header,
    renderCell: (row: T) => (
      <VStack gap={1}>
        {first.renderCell(row)}
        {rest.map((column) => <Fragment key={column.key}>{column.renderCell(row)}</Fragment>)}
      </VStack>
    ),
  }];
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
  const close = <Button label="Show requirements" variant="secondary" width={narrow ? "100%" : undefined} onClick={onClose} />;
  const counted = part === "requirements" ? readiness.figure.applicable : {
    controls: readiness.controls, checks: readiness.checks, policies: readiness.policies, documents: readiness.evidenceDocuments,
  }[part].total;
  const empty = counted === 0
    ? <EmptyState title="Nothing to count yet" isCompact description={NOTHING_COUNTED[part]} />
    : <EmptyState title="Nothing missing" isCompact description="Every item this part counts is in place." />;
  const table = (() => {
    switch (part) {
      case "requirements":
        return (
          <Table data={readiness.requirements.map((row) => ({ ...row, key: row.identifier }))} idKey="key" emptyState={empty}
            columns={stacked<RequirementRow>([
              {
                key: "identifier", header: "Requirement",
                renderCell: (row) => (
                  <Link href={packHref(pack, row.identifier)} hasUnderline>
                    <span className="framework-mono">{row.identifier}</span> {row.title}
                  </Link>
                ),
              },
              { key: "state", header: "Readiness", renderCell: (row) => <ReadinessText state={row.state} /> },
            ], narrow)} />
        );
      case "controls":
        return (
          <Table data={readiness.controls.missing.map((row) => ({ ...row, key: row.controlId }))} idKey="key" emptyState={empty}
            columns={stacked<ControlRow>([
              { key: "title", header: "Control", renderCell: (row) => <ControlLink id={row.controlId} title={row.title} /> },
              { key: "owner", header: "Owner", renderCell: (row) => <Person person={row.owner} inline /> },
              { key: "freshness", header: "Evidence", renderCell: (row) => <FreshnessText state={row.freshness.state} date={row.freshness.date} /> },
              { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} /> },
            ], narrow)} />
        );
      case "checks":
        return (
          <Table data={readiness.checks.missing.map((row) => ({ ...row, key: `${row.controlId}:${row.checkId}` }))} idKey="key" emptyState={empty}
            columns={stacked<CheckRow>([
              { key: "title", header: "Check", renderCell: (row) => <Text type="body" dir="auto">{row.title}</Text> },
              { key: "control", header: "Control", renderCell: (row) => <ControlLink id={row.controlId} title={row.controlTitle} /> },
              { key: "result", header: "Result", renderCell: (row) => <CheckResultBadge result={row.result} /> },
              { key: "checkedAt", header: "Checked", renderCell: (row) => <Text type="body"><DateText value={row.checkedAt} withTime /></Text> },
              { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} /> },
            ], narrow)} />
        );
      case "policies":
        return (
          <Table data={readiness.policies.missing.map((row) => ({ ...row, key: row.policy.policyId }))} idKey="key" emptyState={empty}
            columns={stacked<PolicyRow>([
              { key: "title", header: "Policy", renderCell: (row) => <Text type="body" dir="auto">{row.policy.title}</Text> },
              { key: "state", header: "Status", renderCell: (row) => <PolicyStatus state={row.policy.state} revision={row.policy.currentRevision} /> },
              {
                key: "controls", header: "Linked to",
                renderCell: (row) => (
                  <Text type="body">
                    {row.controls.map((control, index) => (
                      <Fragment key={control.controlId}>{index > 0 && ", "}<Link href={workspaceHref("controls", { control: control.controlId })} hasUnderline>{control.title}</Link></Fragment>
                    ))}
                  </Text>
                ),
              },
              { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} /> },
            ], narrow)} />
        );
      case "documents":
        return (
          <Table data={readiness.evidenceDocuments.missing.map((row) => ({ ...row, key: row.itemId }))} idKey="key" emptyState={empty}
            columns={stacked<DocumentRow>([
              { key: "name", header: "Evidence item", renderCell: (row) => <Text type="body" dir="auto">{row.name}</Text> },
              { key: "control", header: "Control", renderCell: (row) => <ControlLink id={row.controlId} title={row.controlTitle} /> },
              { key: "state", header: "State", renderCell: (row) => <EvidenceItemStateText state={row.state} required evidenceOn={null} dueOn={null} /> },
              { key: "requirements", header: "Requirements", renderCell: (row) => <RequirementCodes pack={pack} identifiers={row.requirements} /> },
            ], narrow)} />
        );
    }
  })();
  return (
    <Region title={title} level={3} headingId="framework-missing-heading" actions={narrow ? undefined : close}>
      {narrow && close}
      {table}
    </Region>
  );
}
