import type { TFunction } from "i18next";
import { i18n } from "../i18n";
import { mergeSavedChanges, type SavedChange, type SavedField } from "../shared/savedChanges";
import { formatCount } from "../ui/format";
import type { Document, Item, Version } from "./editor";
import { mergeOutline, type Outline, type OutlineConflict } from "./mergeOutline";

type Translate = TFunction<"controls-frameworks">;

/** What the form holds after a colleague's version is taken in, and what to tell the person about it. */
export type MergedVersion = {
  document: Document;
  outline: Outline;
  /** Where each entry of the form's outline went. */
  positions: (number | null)[];
  /** The first entry whose field both changed, for the form to show it under the notice. */
  firstConflict: number | null;
  changes: SavedChange[];
};

/** How an entry of the outline is named in the picker and in the notice. */
export function entryTitle(t: Translate, item: Item, position: number) {
  return t("titleOfEntry", {
    type: item.section ? t("section") : t("requirement"),
    id: item.identifier || formatCount(position + 1),
    title: item.title || t("untitled"),
  });
}

/** Merges the version a colleague saved meanwhile into the form that was opened on `opened`. */
export function mergeVersion(t: Translate, opened: Version, saved: Version, document: Document, form: Outline): MergedVersion {
  const isRepublished = saved.baseEdition !== opened.baseEdition;
  const fields: SavedField<Document>[] = [
    { key: "name", label: t("frameworkName"), show: (values) => values.name },
    // After a publication the draft starts without an edition, which the new edition's own line explains.
    ...(isRepublished ? [] : [{ key: "edition" as const, label: t("edition"), show: (values: Document) => values.edition || t("notSet") }]),
    { key: "sourceNote", label: t("sourceNote"), show: (values) => values.sourceNote, isWhole: true },
    { key: "licenceNote", label: t("licenceNote"), show: (values) => values.licenceNote, isWhole: true },
  ];
  const basics = mergeSavedChanges(opened.document, saved.document, document, fields);
  const merged = mergeOutline(opened.document.items, saved.document.items, form);

  const savedItems = saved.document.items;
  const named = (item: Item) => {
    const position = savedItems.indexOf(item);
    return entryTitle(t, item, position === -1 ? Math.max(0, merged.outline.items.indexOf(item)) : position);
  };
  const labels = { title: t("title"), description: t("description") };
  const conflictChange = (conflict: OutlineConflict): SavedChange => {
    const entry = named(conflict.entry);
    if (conflict.kind === "parent") {
      const section = (item: Item | null) => item ? named(item) : t("notSet");
      return { label: `${entry} · ${t("section")}`, saved: section(conflict.saved), yours: section(conflict.yours) };
    }
    if (conflict.kind !== "field") {
      const [saved, yours] = conflict.kind === "removedByYou" ? ["changed", "outlineEntryRemoved"] as const : ["outlineEntryRemoved", "changed"] as const;
      return { label: entry, saved: t(saved), yours: t(yours) };
    }
    const { field, entry: { section, identifier, title } } = conflict;
    const fieldLabel = field === "identifier" ? t(section ? "sectionID" : "requirementID") : labels[field];
    // The entry goes by what did not change here: the changed text is below, once.
    const rest = { identifier: title, title: identifier, description: "" }[field];
    const name = rest ? `${t(section ? "section" : "requirement")} ${rest}` : entry;
    return {
      label: `${name} · ${fieldLabel}`,
      saved: conflict.saved[field] || t("notSet"),
      yours: conflict.yours[field] || t("notSet"),
      isWhole: true,
    };
  };
  const list = (label: string, items: Item[]): SavedChange[] =>
    items.length === 0 ? [] : [{ label, saved: new Intl.ListFormat(i18n.language).format(items.map(named)) }];

  const conflict = merged.conflicts.find((item) => item.kind === "field" || item.kind === "parent");
  const firstConflict = conflict ? merged.outline.origins.indexOf(savedItems.indexOf(conflict.entry)) : -1;
  return {
    document: { ...basics.draft, items: merged.outline.items },
    outline: merged.outline,
    positions: merged.positions,
    firstConflict: firstConflict === -1 ? null : firstConflict,
    changes: [
      ...(isRepublished && saved.baseEdition ? [{ label: t("newPublishedEdition"), saved: saved.baseEdition }] : []),
      ...basics.changes,
      ...merged.conflicts.map(conflictChange),
      ...list(t("outlineEntriesAdded"), merged.added),
      ...list(t("outlineEntriesChanged"), merged.changed),
      ...list(t("outlineEntriesRemoved"), merged.removed),
    ],
  };
}
