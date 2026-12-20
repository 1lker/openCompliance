import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { workspaceHref } from "../routes/paths";
import { ActionLink, EmptyState, ReadinessRows, type ReadinessPart, type ReadinessRow } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import {
  entryMappedCount, entryName, entryPack, entryReadiness, entryRequirementCount,
  type FamilyEntry, type FamilyMember, type FrameworkEntry,
} from "./frameworkFamilies";
import { formatPackEdition, OriginLabel, packHref } from "./pack-display";
import type { components } from "../generated/schema";
import { formatCount } from "../ui/format";
import { evidenceParts } from "./evidenceProgress";
import { readinessWords } from "./Readiness";
import { packKey, type PackSummary } from "./transport";

type ReadinessFigure = components["schemas"]["ReadinessFigure"];

type Props = {
  entries: FrameworkEntry[];
  peekedPack?: PackSummary;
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
  if (figure?.notMet) return <ActionLink tone="accent" href={packHref(pack, undefined, "requirements")} label={translate("reviewGaps")} />;
  if (!pack.superseded && entryMappedCount(entry) < entryRequirementCount(entry)) {
    return <ActionLink tone="accent" href={workspaceHref("frameworks", { pack: packKey(pack), state: "no_control" })} label={translate("mapControls")} />;
  }
  return <ActionLink tone="accent" href={workspaceHref("frameworks", { pack: packKey(pack), tab: "requirements" })} label={translate("reviewRequirements")} />;
}

function nameLink(entry: FrameworkEntry, { onOpen, peekedPack }: Props) {
  const pack = entryPack(entry);
  const label = entryName(entry);
  if (!pack) return label;
  return <Link href={packHref(pack)} color="inherit" aria-current={pack === peekedPack ? "true" : undefined} onClick={(event) => onOpen(pack, event)}>{label}</Link>;
}

function entryMeta(entry: FrameworkEntry): ReactNode {
  if (entry.kind === "pack") {
    const origin = (entry.pack.origin === "custom" || entry.pack.assignedIdentifiers) ? <OriginLabel pack={entry.pack} /> : null;
    return origin ? <>{formatPackEdition(entry.pack)} · {origin}</> : formatPackEdition(entry.pack);
  }
  // One active category is named in place of its own row, which would repeat the framework's bar and figure.
  if (entry.active.length === 1) return entry.active[0]!.label;
  return translate("categoriesShown", { value: entry.active.length, second: entry.members.filter((member) => member.pack).length });
}

function menu(entry: FrameworkEntry, props: Props) {
  const items = entry.kind === "family"
    ? [
      ...entry.active.filter((member) => !member.required).map((member) => ({
        label: translate("remove1", { value: member.label }), onClick: () => props.onRemovePart(member),
      })),
      { label: translate("deactivate1Text", { value: entry.family.name }), variant: "destructive" as const, onClick: () => props.onDeactivate(entry) },
    ]
    : [{ label: translate("deactivate"), variant: "destructive" as const, onClick: () => props.onDeactivate(entry) }];
  return <MoreMenu label={translate("actionsFor1", { value: entryName(entry) })} alignment="end" isDisabled={props.isBusy} items={items} />;
}

function percentText(figure?: ReadinessFigure | null) {
  if (!figure || figure.percent === null || figure.percent === undefined) return undefined;
  return translate("percentage", { value: formatInlineCount(figure.percent) });
}

/** A category left out of a family's scope, offered as an add button under its rows. */
function addPart(entry: FamilyEntry, member: FamilyMember, props: Props): ReadinessPart {
  return {
    key: member.framework, label: member.label, addLabel: translate("add1To2", { value: member.label, second: entry.family.name }),
    isDisabled: props.isBusy, onAdd: () => props.onAddPart(member),
  };
}

/** How many requirements have a control, out of all requirements (sections not counted). */
function controlNote(entry: FrameworkEntry) {
  const total = entryRequirementCount(entry);
  return total > 0 ? translate("requirementsWithControls", { value: formatInlineCount(entryMappedCount(entry)), second: formatInlineCount(total) }) : translate("noRequirements");
}

function segments(figure?: ReadinessFigure | null) {
  if (!figure) return [];
  return [
    { label: translate("met"), count: figure.met - figure.dueSoon, variant: "success" as const },
    { label: translate("dueSoon"), count: figure.dueSoon, variant: "warning" as const },
    { label: translate("notMet"), count: figure.notMet, variant: "error" as const },
  ];
}

/** The figure in words for a screen reader: `19%, 9 of 47 requirements met`. */
function figureLabel(figure?: ReadinessFigure | null) {
  const percent = percentText(figure);
  return figure && percent ? translate("metRequirements", { value: percent, second: formatInlineCount(figure.met), third: formatInlineCount(figure.applicable) }) : undefined;
}

function figureText(figure?: ReadinessFigure | null) {
  const percent = percentText(figure);
  if (!figure || !percent) return <Text type="supporting" color="secondary">{figure ? readinessWords(figure, "short") : translate("notReadYet")}</Text>;
  // The count alone: the bar beside it already draws the share, so a percentage would say it twice.
  return <Text hasTabularNumbers>{translate("partOfTotal", { value: formatInlineCount(figure.met), second: formatInlineCount(figure.applicable) })}</Text>;
}

function evidence(pack?: PackSummary) {
  if (!pack?.evidenceProgress) return undefined;
  return evidenceParts(pack.evidenceProgress).map(({ part, header, label, data }) => ({
    key: part,
    label: part === "checks" || part === "controls" ? header : label,
    header,
    description: label,
    count: translate("partOfTotal", { value: formatCount(data.met), second: formatCount(data.total) }),
  }));
}

function row(entry: FrameworkEntry, props: Props): ReadinessRow {
  const pack = entryPack(entry);
  const figure = entryReadiness(entry);
  const base: ReadinessRow = {
    key: entry.key,
    label: entryName(entry),
    mark: pack ? <Mark kind="framework" id={pack.framework} size="lg">{null}</Mark> : undefined,
    name: nameLink(entry, props),
    meta: <>{entryMeta(entry)} · {controlNote(entry)}</>,
    total: figure?.applicable ?? 0,
    segments: segments(figure),
    figure: figureText(figure),
    figureLabel: figureLabel(figure),
    evidence: entry.kind === "family" && entry.active.length > 1 ? undefined : evidence(pack),
    action: nextStep(entry, figure),
    menu: menu(entry, props),
  };
  if (entry.kind === "pack") return base;
  const addable = entry.members.filter((member) => member.pack && !member.pack.active);
  return {
    ...base,
    children: entry.active.length < 2 ? [] : entry.active.map((member) => {
      const part = member.pack as PackSummary;
      return {
        key: member.framework,
        label: member.label,
        name: <Link href={packHref(part)} color="inherit">{member.label}</Link>,
        total: part.readiness?.applicable ?? 0,
        segments: segments(part.readiness),
        figure: figureText(part.readiness),
        figureLabel: figureLabel(part.readiness),
        evidence: evidence(part),
      };
    }),
    addable: addable.map((member) => addPart(entry, member, props)),
  };
}

/** The active frameworks as one list, with a bar per framework and a row per category of a framework with parts. */
export function ActiveFrameworks(props: Props) {
  const { t } = useTranslation("controls-frameworks");
  const { entries } = props;
  if (!entries.length) {
    return (
      <EmptyState variant="first-use" placement="region" hint={t("chooseAFrameworkBelowToPreviewAndActivate")}>
        {t("noActiveFrameworks")}
      </EmptyState>
    );
  }
  return <ReadinessRows label={t("activeFrameworks")} rows={entries.map((entry) => row(entry, props))} />;
}
