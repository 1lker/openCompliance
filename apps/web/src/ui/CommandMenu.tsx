import { useTranslation } from "react-i18next";
import { CommandPalette, CommandPaletteFooter, CommandPaletteInput, useCommandPaletteContext } from "@astryxdesign/core/CommandPalette";
import { IconButton } from "@astryxdesign/core/IconButton";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { SearchableItem, SearchSource } from "@astryxdesign/core/Typeahead";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ComponentProps, type ReactNode, type RefObject } from "react";

import { useIsNarrow } from "./breakpoints";
import { followHref } from "./commandActions";
import { InfoDialog } from "./overlay/Dialogs";
import { hasOpenMenuOrListbox } from "./overlay/OverlayPresence";
import { CommandRowSkeleton } from "./states/PageSkeleton";
import { commandShortcut, listKeyLabel, listShortcuts, matchesSearch, previewShortcuts, searchShortcuts, shortcuts } from "./shortcuts";

type CommandIcon = ComponentProps<typeof Icon>["icon"];

export type ShellCommand = {
  id: string;
  sequence?: string;
  label: string;
  /** The heading the command is listed under. Commands keep the order they are given in, group by group. */
  group: string;
  icon?: CommandIcon;
  /** Extra words that find the command, such as the rail group a page sits in. */
  keywords?: readonly string[];
  /** A short passive note at the end of the row, such as `Current`. */
  hint?: string;
  isDestructive?: boolean;
  /** Found by typing only, so the menu opens short. */
  isTypedOnly?: boolean;
  run: () => void;
};

/** A record the menu found for the typed words: it opens like a click on its row in the register. */
export type RecordCommand = {
  id: string;
  label: string;
  /** The register it belongs to, which is also its heading in the menu (`Controls`, `Risks`). */
  group: string;
  icon?: CommandIcon;
  hint?: string;
  /** What stands after the hint, such as how late the work is. */
  note?: ReactNode;
  href: string;
  /** The id of the record the row opens, when its own id is not that: work on a record has an id of its own. */
  opens?: string;
};

/** A list the menu shows before anything is typed, while its records may still be on their way. */
export type OpeningSection = {
  id: string;
  group: string;
  /** How many rows stand in for the records until they are here. */
  rows: number;
  /** Never fails: a refused or failed read is an empty list. */
  records: Promise<RecordCommand[]>;
};

/** Words shorter than this search pages and commands only. */
const RECORD_SEARCH_MIN = 2;
/** Records are asked for once typing pauses this long, so each keystroke does not reach the server. */
const RECORD_SEARCH_DEBOUNCE_MS = 200;

function waitOrAbort(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = window.setTimeout(resolve, ms);
    signal.addEventListener("abort", () => {
      window.clearTimeout(timer);
      reject(signal.reason);
    }, { once: true });
  });
}

/** The start of the id of a command that presses a control of the open page. Those stand first in the list. */
export const SCREEN_ACTION_PREFIX = "screen:";

/** How many create commands typing lists while records match too, so the records stay in sight. */
const CREATE_BESIDE_RECORDS = 5;

/** A row without a record: one that is still being read, or one that keeps its place so the rows under it stay put. */
type StandIn = "loading" | "blank";

type CommandItem = SearchableItem<{ group: string; icon?: CommandIcon; hint?: string; note?: ReactNode; standIn?: StandIn; current?: boolean; isDestructive?: boolean; keywords: readonly string[] }>;

function recordItem({ id, label, group, icon, hint, note }: RecordCommand): CommandItem {
  return { id, label, auxiliaryData: { group, icon, hint, note, keywords: [] } };
}

/** Records the server or the browser gives within this time show at once, with no placeholder before them. */
const OPENING_GRACE_MS = 50;

/** One opening of the menu: its sections and the records that have arrived. */
type Opening = {
  from: () => OpeningSection[];
  sections: OpeningSection[];
  records: Map<string, RecordCommand[]>;
  /** What each section with records showed last: those records, and how many rows it took with its blank ones. */
  listed: Map<string, { shown: RecordCommand[]; height: number }>;
  /** Resolves when every section is here or the grace is over. */
  isDue: Promise<void>;
};

function startOpening(from: () => OpeningSection[], onLateRecords: () => void): Opening {
  const sections = from();
  const records = new Map<string, RecordCommand[]>();
  let isLate = false;
  const reads = Promise.all(sections.map(async (section) => {
    records.set(section.id, await section.records);
    if (isLate) onLateRecords();
  }));
  const grace = new Promise<void>((resolve) => window.setTimeout(resolve, OPENING_GRACE_MS));
  const isDue = Promise.race([reads.then(() => undefined), grace]).then(() => { isLate = true; });
  return { from, sections, records, listed: new Map(), isDue };
}

/**
 * The rows of an opening as it stands. A record is listed once, told by its id. With `keepsPlaces` every section keeps the
 * height it was last shown at and the records it had, so the row the member has chosen does not move or change.
 */
function openingItems({ sections, records, listed }: Opening, keepsPlaces: boolean): CommandItem[] {
  const opened = new Set<string>();
  return sections.flatMap(({ id: sectionId, group, rows }) => {
    const standIns = (from: number, to: number, standIn: StandIn) => Array.from({ length: Math.max(0, to - from) }, (_, index): CommandItem => ({
      id: `${standIn}:${sectionId}:${from + index}`,
      label: "",
      auxiliaryData: { group, standIn, keywords: [] },
    }));
    const found = records.get(sectionId);
    if (!found) return standIns(0, rows, "loading");
    const last = keepsPlaces ? listed.get(sectionId) : undefined;
    const shown = last?.shown ?? found.filter(({ id, opens = id }) => !opened.has(opens));
    // A section that had no records yet stood as tall as its placeholders.
    const height = keepsPlaces ? last?.height ?? rows : shown.length;
    listed.set(sectionId, { shown, height });
    for (const { id, opens = id } of shown) opened.add(opens);
    return [...shown.map(recordItem), ...standIns(shown.length, height, "blank")];
  });
}

/** Lower case without accents, so `erisim` finds `Erişim` and `İ` matches `i` in every language. */
export function fold(text: string): string {
  return text.toLowerCase().normalize("NFD").replace(/\p{M}/gu, "").replaceAll("ı", "i");
}

/**
 * The commands that hold every typed word in their label, heading or keywords. The group with the closest label leads
 * (one that starts with the words, then one with a word that does), so `ris` still opens Risks before it adds a risk.
 */
function rankCommands(items: readonly CommandItem[], query: string): CommandItem[] {
  const typed = fold(query.trim());
  const words = typed.split(/\s+/);
  const groups = new Map<string, { best: number; found: { item: CommandItem; rank: number }[] }>();
  for (const item of items) {
    const label = fold(item.label);
    const { group = "", hint = "", keywords = [] } = item.auxiliaryData ?? {};
    const text = [label, ...[group, hint, ...keywords].map(fold)].join(" ");
    if (!words.every((word) => text.includes(word))) continue;
    const rank = label.startsWith(typed) ? 0 : label.includes(` ${typed}`) ? 1 : label.includes(typed) ? 2 : 3;
    const entry = groups.get(group) ?? { best: rank, found: [] };
    entry.best = Math.min(entry.best, rank);
    entry.found.push({ item, rank });
    groups.set(group, entry);
  }
  return [...groups.values()]
    .sort((a, b) => a.best - b.best)
    .flatMap(({ found }) => found.sort((a, b) => a.rank - b.rank).map(({ item }) => item));
}

/**
 * Follows an in-app link exactly as a click on a rail link does: placing the link inside the rail's
 * `[data-oc-nav="rail"]` scope gives it the rail's rules (its canonical address, and no "came from" back link).
 */
export function followRailHref(href: string) {
  followHref(href, document.querySelector<HTMLElement>('[data-oc-nav="rail"]') ?? undefined);
}

function isModalOpen(): boolean {
  return Array.from(document.querySelectorAll("dialog[open]")).some((dialog) => {
    try {
      return dialog.matches(":modal");
    } catch {
      return false;
    }
  });
}

export function useCommandMenuShortcut(enabled: boolean, onOpen: () => void, onHelp: () => void) {
  useEffect(() => {
    if (!enabled) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey) return;
      const help = event.key === shortcuts["shell:shortcuts"].text && !event.metaKey && !event.ctrlKey;
      if (!help && !matchesSearch(event)) return;
      if (isModalOpen()) return;
      if (help) {
        const target = event.target;
        if (target instanceof HTMLElement && target.isContentEditable) return;
        if (target instanceof Element && target.closest(
          'input, textarea, select, [role="textbox"], [role="searchbox"], [role="combobox"], [role="dialog"]',
        )) return;
        if (hasOpenMenuOrListbox()) return;
      }
      event.preventDefault();
      if (help) onHelp();
      else onOpen();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled, onOpen, onHelp]);
}

function ShortcutGroup({ title, rows }: {
  title: string;
  rows: readonly { label: string; text: string }[];
}) {
  return (
    <VStack as="section" gap={1}>
      <Text as="h3" type="label" weight="semibold">{title}</Text>
      {rows.map(({ label, text }) => (
        <HStack key={label} gap={3} justify="between" vAlign="center">
          <Text as="span" type="label">{label}</Text>
          <kbd className="oc-sb-kbd">{text}</kbd>
        </HStack>
      ))}
    </VStack>
  );
}

export function ShortcutsDialog({ isOpen, onClose, commands }: {
  isOpen: boolean;
  onClose: () => void;
  commands: readonly ShellCommand[];
}) {
  const { t } = useTranslation("shell-home");
  const { t: listLabel } = useTranslation("controls-frameworks");
  const shellRow = ({ label, text }: { label: string; text: string }) => ({ label: t(label), text });
  return (
    <InfoDialog title={t("shell.keyboardShortcuts")} isOpen={isOpen} onClose={onClose}>
      <VStack gap={2}>
        <ShortcutGroup title={t("shell.shortcutSearch")} rows={Object.values(searchShortcuts).map(shellRow)} />
        <ShortcutGroup title={t("shell.shortcutLists")} rows={listShortcuts.map(({ label, keys }) => ({
          label: listLabel(label),
          text: keys.map((key) => listKeyLabel(key, listLabel("listSpace"))).join(" / "),
        }))} />
        <ShortcutGroup title={t("shell.goTo")} rows={[
          shellRow(shortcuts.pageTab),
          ...commands.flatMap(({ label, sequence }) => sequence
            ? [{ label, text: sequence.replace(" ", ` ${t("shell.shortcutThen")} `) }]
            : []),
        ]} />
        <ShortcutGroup title={t("shell.shortcutPreview")} rows={Object.values(previewShortcuts).map(shellRow)} />
      </VStack>
    </InfoDialog>
  );
}

function CommandRow({ item }: { item: CommandItem }) {
  const aux = item.auxiliaryData;
  const { t } = useTranslation("controls-frameworks");
  const shortcut = commandShortcut(item.id);
  if (aux?.standIn) return <CommandRowSkeleton label={t("loading")} isBlank={aux.standIn === "blank"} />;
  return (
    <HStack gap={3} vAlign="center" className="oc-command-row" data-current={aux?.current || undefined} data-destructive={aux?.isDestructive || undefined}>
      {aux?.icon !== undefined && <Icon icon={aux.icon} size="sm" color="secondary" />}
      <HStack as="span" gap={3} vAlign="center" className="oc-command-text">
        <Text as="span" type="label" className="oc-command-label">{item.label}</Text>
        {(aux?.hint || aux?.note) && (
          <HStack as="span" gap={2} vAlign="center" wrap="wrap">
            {aux.hint && <Text as="span" type="supporting" color="secondary">{aux.hint}</Text>}
            {aux.note && <Text as="span" type="supporting" color="secondary">{aux.note}</Text>}
          </HStack>
        )}
      </HStack>
      {shortcut && <kbd className="oc-command-shortcut oc-sb-kbd">{shortcut}</kbd>}
    </HStack>
  );
}

/** The typed words for which the member's chosen row left the list. Nothing is chosen for them after that. */
type LostChoice = RefObject<string | null>;

/** The chosen row while the list is asked for again under the same words, until the answer is here. */
type WaitingChoice = RefObject<{ id: string; query: string } | null>;

/**
 * Fills the first result as soon as the typed words are answered, so the member sees which row Enter opens. With nothing
 * typed no row is filled, because the first one may act on the open record.
 */
function FirstResultHighlight({ lost, waiting }: { lost: LostChoice; waiting: WaitingChoice }) {
  const palette = useCommandPaletteContext();
  const isDue = Boolean(palette?.search.trim()) && !palette?.isBusy && palette?.highlightedIndex === -1
    && palette.selectableItems.length > 0;
  const highlight = palette?.setHighlightedIndex;
  const query = palette?.search;
  useEffect(() => {
    if (isDue && lost.current !== query && !waiting.current) highlight?.(0);
  }, [isDue, highlight, lost, waiting, query]);
  return null;
}

/** Lists the records that arrived after the menu opened. The row the member has chosen stays chosen, in its place. */
function LateRecords({ arrivals, onList }: { arrivals: number; onList: (keepsPlaces: boolean) => void }) {
  const palette = useCommandPaletteContext();
  const current = useRef(palette);
  current.current = palette;
  useLayoutEffect(() => {
    const menu = current.current;
    // While words are typed the list answers them; clearing them reads the opening again.
    if (arrivals === 0 || !menu?.isOpen || menu.search !== "") return;
    const chosen = menu.highlightedIndex;
    onList(chosen >= 0);
    menu.setSearch("");
    if (chosen >= 0) menu.setHighlightedIndex(chosen);
  }, [arrivals, onList]);
  return null;
}

/**
 * Keeps the choice with its record: a list that is replaced under the chosen row does not hand the choice to whatever now
 * stands there, and one that is asked for again under the same words keeps it. Also takes the arrow keys past the rows
 * that hold no record.
 */
function ChosenRowGuard({ lost, waiting, askedAgain }: {
  lost: LostChoice;
  waiting: WaitingChoice;
  askedAgain: RefObject<boolean>;
}) {
  const palette = useCommandPaletteContext();
  const last = useRef<{ index: number; id?: string; list?: readonly unknown[] }>({ index: -1 });
  const highlighted = palette?.highlightedIndex ?? -1;
  const results = palette?.searchResults;
  const highlight = palette?.setHighlightedIndex;
  const query = palette?.search ?? "";
  const isBusy = palette?.isBusy ?? false;
  useLayoutEffect(() => {
    if (lost.current !== query) lost.current = null;
    if (waiting.current?.query !== query) waiting.current = null;
    const items = (results ?? []) as readonly CommandItem[];
    const isRecord = (item: CommandItem | undefined) => item !== undefined && !item.auxiliaryData?.standIn;
    const { index, id, list } = last.current;
    if (highlighted < 0) {
      // Asking again, which a change in the app behind the menu does, clears the highlight before the answer is here.
      if (askedAgain.current && id !== undefined) waiting.current = { id, query };
      askedAgain.current = false;
      last.current = { index: highlighted, list: results };
      // Until then the palette shows a narrowed copy of the old list, which says nothing about what the answer holds.
      if (!waiting.current || isBusy) return;
      const at = items.findIndex((item) => item.id === waiting.current?.id);
      if (at < 0) {
        lost.current = query;
        waiting.current = null;
        return;
      }
      highlight?.(at);
      return;
    }
    waiting.current = null;
    if (id !== undefined && list !== results && items[highlighted]?.id !== id) {
      const moved = items.findIndex((item) => item.id === id);
      last.current = { index: moved, id: moved >= 0 ? id : undefined, list: results };
      if (moved < 0) lost.current = query;
      highlight?.(moved);
      return;
    }
    if (!items[highlighted] || isRecord(items[highlighted])) {
      last.current = { index: highlighted, id: items[highlighted]?.id, list: results };
      return;
    }
    const after = items.findIndex((item, at) => at > highlighted && isRecord(item));
    const before = items.reduce((nearest, item, at) => (at < highlighted && isRecord(item) ? at : nearest), -1);
    const [first, second] = highlighted > index ? [after, before] : [before, after];
    highlight?.(first >= 0 ? first : second);
  }, [highlighted, results, highlight, query, isBusy, lost, waiting, askedAgain]);
  return null;
}

/** Closes as Escape does, which also drops the typed words and the list, so the next opening does not start on them. */
function CloseButton({ label }: { label: string }) {
  const palette = useCommandPaletteContext();
  return (
    <IconButton
      className="oc-command-close"
      label={label}
      icon={<Icon icon="close" />}
      variant="ghost"
      onClick={() => palette?.onClose()}
    />
  );
}

/** Says that nothing matches only once every search has answered; until then the field's spinner is the answer. */
function NoMatch({ children }: { children: string }) {
  return useCommandPaletteContext()?.isBusy ? null : children;
}

/**
 * Keeps a resting mouse from choosing a row. When the list changes or scrolls under a pointer that has not moved, the
 * browser still reports it over a new row, and `Enter` would open that row instead of the best match.
 */
function useMovedPointerOnly(isOpen: boolean) {
  useEffect(() => {
    if (!isOpen) return;
    let position = "";
    let skipped: Element | null = null;
    const place = (event: MouseEvent) => `${event.screenX},${event.screenY}`;
    const onMouseOver = (event: MouseEvent) => {
      if (!event.isTrusted || !(event.target instanceof Element) || !event.target.closest(".oc-command-menu")) return;
      const isResting = position === "" || position === place(event);
      position = place(event);
      skipped = isResting ? event.target : null;
      if (isResting) event.stopPropagation();
    };
    const onMouseMove = (event: MouseEvent) => {
      if (position === place(event)) return;
      position = place(event);
      // The row it rests on was passed over, and moving inside that row reports nothing new, so say it now.
      if (skipped?.isConnected) skipped.dispatchEvent(new MouseEvent("mouseover", { bubbles: true }));
      skipped = null;
    };
    window.addEventListener("mouseover", onMouseOver, true);
    window.addEventListener("mousemove", onMouseMove, true);
    return () => {
      window.removeEventListener("mouseover", onMouseOver, true);
      window.removeEventListener("mousemove", onMouseMove, true);
    };
  }, [isOpen]);
}

/** The menu's preferred width and its height cap; `shell.css` sets the height itself. */
const MENU_WIDTH = "min(42rem, calc(100vw - 2 * var(--spacing-4)))";
const MENU_MAX_HEIGHT = "calc(100dvh - 2 * var(--spacing-4))";

export function CommandMenu({
  commands,
  isOpen,
  onOpenChange,
  searchRecords,
  openingRecords,
}: {
  commands: readonly ShellCommand[];
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
  /** Finds records for the typed words; their groups follow the matching pages and commands. */
  searchRecords?: (query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
  /** The records the menu lists before anything is typed, after the open page's own actions and before the rest. */
  openingRecords?: () => OpeningSection[];
}) {
  const { t } = useTranslation("shell-home");
  const narrow = useIsNarrow();
  useMovedPointerOnly(isOpen);
  const fieldLabel = searchRecords ? t("shell.searchPagesRecordsAndCommands") : t("shell.searchPagesAndCommands");
  const byId = useMemo(() => new Map(commands.map((command) => [command.id, command])), [commands]);
  const foundRecords = useRef(new Map<string, RecordCommand>());
  const opening = useRef<Opening | null>(null);
  const keepsPlaces = useRef(false);
  const lostChoice = useRef<string | null>(null);
  const waitingChoice = useRef<{ id: string; query: string } | null>(null);
  /** The words the list was last asked for, and whether the newest request repeated them. */
  const askedQuery = useRef<string | null>(null);
  const askedAgain = useRef(false);
  const noteAsked = useCallback((query: string) => {
    askedAgain.current = askedQuery.current === query;
    askedQuery.current = query;
  }, []);
  const [arrivals, setArrivals] = useState(0);
  // Once a row was chosen the places are kept until something is typed or the menu closes, however often it lists again.
  const onList = useCallback((keeps: boolean) => { keepsPlaces.current ||= keeps; }, []);
  useEffect(() => {
    if (isOpen) return;
    opening.current = null;
    keepsPlaces.current = false;
    lostChoice.current = null;
    waitingChoice.current = null;
    askedQuery.current = null;
    askedAgain.current = false;
  }, [isOpen]);
  /** The words the listed results answer: the list trails the typing while records are looked up. */
  const answeredQuery = useRef("");
  const items = useMemo(() => commands.map((command): CommandItem => ({
    id: command.id,
    label: command.label,
    auxiliaryData: {
      group: command.group,
      icon: command.icon,
      hint: command.hint,
      current: Boolean(command.hint) && (command.id.startsWith("go:") || command.id.startsWith("theme:")),
      isDestructive: command.isDestructive,
      keywords: command.keywords ?? [],
    },
  })), [commands]);
  const staticSource = useMemo<SearchSource<CommandItem>>(() => {
    const typedOnly = new Set(commands.filter((command) => command.isTypedOnly).map(({ id }) => id));
    const atRest = items.filter(({ id }) => !typedOnly.has(id));
    return {
      bootstrap: () => atRest,
      search: (query) => query.trim() ? rankCommands(items, query) : atRest,
    };
  }, [commands, items]);
  const source = useMemo<SearchSource<CommandItem>>(() => {
    if (!searchRecords) {
      return {
        bootstrap: () => { noteAsked(""); return staticSource.bootstrap(); },
        search: (query) => { noteAsked(query); return staticSource.search(query); },
      };
    }
    let controller: AbortController | null = null;
    return {
      async bootstrap() {
        noteAsked("");
        const keeps = keepsPlaces.current;
        if (openingRecords && opening.current?.from !== openingRecords) {
          const started: Opening = startOpening(openingRecords, () => {
            if (opening.current === started) setArrivals((count) => count + 1);
          });
          opening.current = started;
        }
        const now = openingRecords ? opening.current : null;
        const atRest = await Promise.resolve(staticSource.bootstrap());
        await now?.isDue;
        const ownActions = atRest.filter(({ id }) => id.startsWith(SCREEN_ACTION_PREFIX));
        for (const record of [...(now?.records.values() ?? [])].flat()) foundRecords.current.set(record.id, record);
        return [...ownActions, ...(now ? openingItems(now, keeps) : []), ...atRest.slice(ownActions.length)];
      },
      cancel() {
        controller?.abort();
        controller = null;
      },
      async search(query) {
        keepsPlaces.current = false;
        noteAsked(query);
        const needle = query.trim();
        const local = await Promise.resolve(staticSource.search(query));
        if (needle.length < RECORD_SEARCH_MIN) {
          answeredQuery.current = needle;
          return local;
        }
        controller?.abort();
        const own = new AbortController();
        controller = own;
        await waitOrAbort(RECORD_SEARCH_DEBOUNCE_MS, own.signal);
        let records: RecordCommand[] = [];
        try {
          records = await searchRecords(needle, own.signal);
        } catch {
          if (own.signal.aborted) throw own.signal.reason;
        }
        for (const record of records) foundRecords.current.set(record.id, record);
        answeredQuery.current = needle;
        const createGroup = t("shell.create");
        let created = 0;
        return [
          ...(records.length === 0 ? local : local.filter(({ auxiliaryData }) =>
            auxiliaryData?.group !== createGroup || ++created <= CREATE_BESIDE_RECORDS)),
          ...records.map(recordItem),
        ];
      },
    };
  }, [staticSource, searchRecords, openingRecords, noteAsked, t]);

  const handleValueChange = useCallback((value: string) => {
    const command = byId.get(value);
    const record = foundRecords.current.get(value);
    onOpenChange(false);
    if (record) {
      window.requestAnimationFrame(() => followRailHref(record.href));
      return;
    }
    if (!command) return;
    // Run after the palette has closed and handed focus back, so a navigation's own focus move wins.
    window.requestAnimationFrame(() => command.run());
  }, [byId, onOpenChange]);

  // While the records are still looked up no row is filled yet; Enter then takes the best match, as a launcher does.
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Enter" || event.isComposing || event.keyCode === 229 || event.defaultPrevented) return;
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      const input = event.target;
      if (!(input instanceof HTMLInputElement) || !input.closest(".oc-command-menu")) return;
      // With nothing typed the first row may act on the open record, so Enter waits for a choice.
      const typed = input.value.trim();
      if (input.getAttribute("aria-activedescendant") || !typed) return;
      event.preventDefault();
      // The chosen row left the list, or is still on its way back: Enter never opens a row nobody chose.
      if (lostChoice.current === input.value || waitingChoice.current?.query === input.value) return;
      // The best match for the typed words, never the row that an earlier list still shows first.
      const [best] = rankCommands(items, typed);
      if (best) {
        handleValueChange(best.id);
        return;
      }
      if (searchRecords && answeredQuery.current !== typed) return;
      const first = input.closest(".oc-command-menu")?.querySelector<HTMLElement>('[role="option"]:not([aria-disabled="true"])');
      first?.click();
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [isOpen, items, handleValueChange, searchRecords]);

  return (
    <CommandPalette<CommandItem>
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      searchSource={source}
      label={t("shell.searchAndGoTo")}
      width={MENU_WIDTH}
      maxHeight={MENU_MAX_HEIGHT}
      input={(
        <>
          <FirstResultHighlight lost={lostChoice} waiting={waitingChoice} />
          <LateRecords arrivals={arrivals} onList={onList} />
          <ChosenRowGuard lost={lostChoice} waiting={waitingChoice} askedAgain={askedAgain} />
          <CommandPaletteInput
            // A phone has no room for the whole sentence beside the close button; the field's name still says it.
            placeholder={narrow ? t("shell.search") : fieldLabel}
            label={fieldLabel}
            endContent={<CloseButton label={t("shell.peekClose")} />}
          />
        </>
      )}
      footer={<CommandPaletteFooter className="oc-command-footer" />}
      emptyBootstrapText={<></>}
      emptySearchText={<NoMatch>{searchRecords ? t("shell.noPageRecordOrCommandMatches") : t("shell.noPageOrCommandMatches")}</NoMatch>}
      renderItem={(item) => <CommandRow item={item} />}
      onValueChange={handleValueChange}
      className="oc-command-menu"
    />
  );
}
