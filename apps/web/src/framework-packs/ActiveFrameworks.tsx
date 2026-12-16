import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { workspaceHref } from "../routes/paths";
import {
  ActionLink, EmptyState, ReadinessCard, ReadinessRows, TileGrid,
  type ReadinessCount, type ReadinessPart, type ReadinessRow,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import {
  entryMappedCount, entryName, entryPack, entryReadiness, entryRequirementCount,
  type FamilyEntry, type FamilyMember, type FrameworkEntry,
} from "./frameworkFamilies";
import { formatPackEdition, OriginLabel, packHref } from "./pack-display";
import type { components } from "../generated/schema";
import { readinessWords } from "./Readiness";

type ReadinessFigure = components["schemas"]["ReadinessFigure"];
import { packKey, type PackSummary } from "./transport";

export type ActiveDesign = "a" | "b";

type Props = {
  entries: FrameworkEntry[];
  design: ActiveDesign;
  /** A write is running: menus and add buttons wait. */
  isBusy: boolean;
  /** Opens a pack's peek from its name, as a plain click does on the list. */
  onOpen: (pack: PackSummary, event: React.MouseEvent<HTMLAnchorElement | HTMLButtonElement>) => void;
  onDeactivate: (entry: FrameworkEntry) => void;
  /** Adds one optional part of a family, or removes one. */
  onAddPart: (member: FamilyMember) => void;
  onRemovePart: (member: FamilyMember) => void;
};

/** The one next step of an active framework: its gaps while any requirement is not met, else mapping, else its requirements. */
function nextStep(entry: FrameworkEntry, figure?: ReadinessFigure) {
  const pack = entryPack(entry);
  if (!pack) return null;
  if (figure?.notMet) return <ActionLink href={packHref(pack, undefined, "requirements")} label="Review gaps" />;
  if (!pack.superseded && entryMappedCount(entry) < entryRequirementCount(entry)) {
    return <ActionLink href={workspaceHref("frameworks", { pack: packKey(pack), state: "no_control" })} label="Map controls" />;
  }
  return <ActionLink href={workspaceHref("frameworks", { pack: packKey(pack), tab: "requirements" })} label="Review requirements" />;
}

function nameLink(entry: FrameworkEntry, onOpen: Props["onOpen"]) {
  const pack = entryPack(entry);
  const label = entryName(entry);
  if (!pack) return label;
  return <Link href={packHref(pack)} color="inherit" onClick={(event) => onOpen(pack, event)}>{label}</Link>;
}

function entryMeta(entry: FrameworkEntry): ReactNode {
  if (entry.kind === "pack") {
    const origin = (entry.pack.origin === "custom" || entry.pack.assignedIdentifiers) ? <OriginLabel pack={entry.pack} /> : null;
    return origin ? <>{formatPackEdition(entry.pack)} · {origin}</> : formatPackEdition(entry.pack);
  }
  return `${entry.active.length} of ${entry.members.filter((member) => member.pack).length} categories`;
}

function counts(figure: ReadinessFigure | undefined): ReadinessCount[] {
  if (!figure) return [];
  return [
    { label: "not met", count: figure.notMet, tone: "error" as const },
    { label: "met", count: figure.met - figure.dueSoon, tone: "success" as const },
    ...(figure.dueSoon > 0 ? [{ label: "due soon", count: figure.dueSoon, tone: "warning" as const }] : []),
  ];
}

function menu(entry: FrameworkEntry, props: Props) {
  const items = entry.kind === "family"
    ? [
      ...entry.active.filter((member) => !member.required).map((member) => ({
        label: `Remove ${member.label}`, onClick: () => props.onRemovePart(member),
      })),
      { label: `Deactivate ${entry.family.name}`, variant: "destructive" as const, onClick: () => props.onDeactivate(entry) },
    ]
    : [{ label: "Deactivate", variant: "destructive" as const, onClick: () => props.onDeactivate(entry) }];
  return <MoreMenu label={`Actions for ${entryName(entry)}`} alignment="end" isDisabled={props.isBusy} items={items} />;
}

function percentText(figure?: ReadinessFigure | null) {
  if (!figure || figure.percent === null || figure.percent === undefined) return undefined;
  return `${figure.percent}%`;
}

/** A family's parts as pills: the ones in scope link to their requirements with their figure, the others add. */
function familyParts(entry: FamilyEntry, props: Props): { label: string; items: ReadinessPart[] } {
  return {
    label: entry.family.partsLabel,
    items: entry.members.filter((member) => member.pack).map((member) => partOf(entry, member, props)),
  };
}

function partOf(entry: FamilyEntry, member: FamilyMember, props: Props): ReadinessPart {
  const pack = member.pack as PackSummary;
  if (!pack.active) {
    return {
      key: member.framework, label: member.label, addLabel: `Add ${member.label} to ${entry.family.name}`,
      isDisabled: props.isBusy, onAdd: () => props.onAddPart(member),
    };
  }
  const percent = percentText(pack.readiness);
  return {
    key: member.framework, label: member.label, href: packHref(pack), figure: percent,
    accessibleLabel: percent ? `${member.label}, ${percent} ready, ${pack.readiness?.met} of ${pack.readiness?.applicable} met` : undefined,
  };
}

/** How many requirements have a control, out of all requirements (sections not counted). */
function controlNote(entry: FrameworkEntry) {
  const total = entryRequirementCount(entry);
  return total > 0 ? `${entryMappedCount(entry)} of ${total} have a control` : "No requirements";
}

function Card({ entry, props }: { entry: FrameworkEntry; props: Props }) {
  const pack = entryPack(entry);
  const figure = entryReadiness(entry);
  const percent = percentText(figure);
  return (
    <ReadinessCard
      label={entryName(entry)}
      mark={pack ? <Mark kind="framework" id={pack.framework} size="lg">{null}</Mark> : null}
      name={nameLink(entry, props.onOpen)}
      meta={entryMeta(entry)}
      menu={menu(entry, props)}
      ring={figure && percent ? {
        value: figure.met, max: Math.max(figure.applicable, 1), centre: percent, caption: `${figure.met} of ${figure.applicable}`,
        label: `Readiness: ${percent}, ${figure.met} of ${figure.applicable} requirements met`,
      } : undefined}
      empty={figure ? <Text color="secondary">{readinessWords(figure, "short")}</Text> : undefined}
      counts={counts(figure)}
      note={controlNote(entry)}
      parts={entry.kind === "family" ? familyParts(entry, props) : undefined}
      action={nextStep(entry, figure)}
    />
  );
}

function segments(figure?: ReadinessFigure | null) {
  if (!figure) return [];
  return [
    { label: "Met", count: figure.met - figure.dueSoon, variant: "success" as const },
    { label: "Due soon", count: figure.dueSoon, variant: "warning" as const },
    { label: "Not met", count: figure.notMet, variant: "error" as const },
  ];
}

function figureText(figure?: ReadinessFigure | null) {
  const percent = percentText(figure);
  if (!figure || !percent) return <Text type="supporting" color="secondary">{figure ? readinessWords(figure, "short") : "Not read yet"}</Text>;
  return (
    <Text hasTabularNumbers>
      <Text weight="medium" hasTabularNumbers>{percent}</Text>
      <Text type="supporting" color="secondary" hasTabularNumbers>{` · ${figure.met} of ${figure.applicable}`}</Text>
    </Text>
  );
}

function row(entry: FrameworkEntry, props: Props): ReadinessRow {
  const pack = entryPack(entry);
  const figure = entryReadiness(entry);
  const base: ReadinessRow = {
    key: entry.key,
    label: entryName(entry),
    mark: pack ? <Mark kind="framework" id={pack.framework} size="lg">{null}</Mark> : undefined,
    name: nameLink(entry, props.onOpen),
    meta: <>{entryMeta(entry)} · {controlNote(entry)}</>,
    total: figure?.applicable ?? 0,
    segments: segments(figure),
    figure: figureText(figure),
    action: nextStep(entry, figure),
    menu: menu(entry, props),
  };
  if (entry.kind === "pack") return base;
  const addable = entry.members.filter((member) => member.pack && !member.pack.active);
  return {
    ...base,
    children: entry.active.map((member) => {
      const part = member.pack as PackSummary;
      return {
        key: member.framework,
        label: member.label,
        name: <Link href={packHref(part)} color="inherit">{member.label}</Link>,
        total: part.readiness?.applicable ?? 0,
        segments: segments(part.readiness),
        figure: figureText(part.readiness),
      };
    }),
    addable: addable.map((member) => partOf(entry, member, props)),
  };
}

/** The active frameworks: a readiness card each (design A) or one list with a bar per framework (design B). */
export function ActiveFrameworks(props: Props) {
  const { entries, design } = props;
  if (!entries.length) {
    return (
      <EmptyState variant="first-use" placement="region" hint="Choose a framework below to preview and activate it.">
        No active frameworks
      </EmptyState>
    );
  }
  if (design === "b") return <ReadinessRows label="Active frameworks" rows={entries.map((entry) => row(entry, props))} />;
  return (
    <TileGrid maxColumns={2} aria-label="Active frameworks">
      {entries.map((entry) => <Card key={entry.key} entry={entry} props={props} />)}
    </TileGrid>
  );
}
