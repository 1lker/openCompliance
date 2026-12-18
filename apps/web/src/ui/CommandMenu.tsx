import { useTranslation } from "react-i18next";
import { CommandPalette, CommandPaletteFooter, CommandPaletteInput } from "@astryxdesign/core/CommandPalette";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { createStaticSource, type SearchableItem, type SearchSource } from "@astryxdesign/core/Typeahead";
import { useCallback, useEffect, useMemo, useRef, type ComponentProps } from "react";

import { pageTabSelector } from "./layout/HeaderShortcuts";
import { goPrefix, pageTabKeys } from "./shortcuts";
import { listKeyLabel, listShortcuts } from "./layout/useListKeyboard";
import { InfoDialog } from "./overlay/Dialogs";
import { hasOpenMenuOrListbox } from "./overlay/OverlayPresence";
import { commandShortcut, matchesSearch, previewShortcuts, searchShortcuts, shortcuts } from "./shortcuts";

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
  href: string;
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

type CommandItem = SearchableItem<{ group: string; icon?: CommandIcon; hint?: string; current?: boolean; keywords: readonly string[] }>;

/**
 * Follows an in-app link exactly as a click on a rail link does: the shell's one document click listener turns it into
 * a router navigation, and placing the link inside the rail's `[data-oc-nav="rail"]` scope gives it the rail's rules
 * (its canonical address, and no "came from" back link). Outside a signed-in shell it is an ordinary link click.
 */
export function followRailHref(href: string) {
  const scope = document.querySelector<HTMLElement>('[data-oc-nav="rail"]') ?? document.body;
  const link = document.createElement("a");
  link.href = href;
  link.hidden = true;
  link.tabIndex = -1;
  link.setAttribute("aria-hidden", "true");
  scope.append(link);
  try {
    link.click();
  } finally {
    link.remove();
  }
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

export function useCommandMenuShortcut(enabled: boolean, onOpen: () => void, onHelp: () => void, commands: readonly ShellCommand[]) {
  // Resolve G sequences before the list sees a single key such as C or X.
  const pending = useRef(0);
  useEffect(() => {
    if (!enabled) return;
    const reset = () => { pending.current = 0; };
    const navigate = (event: KeyboardEvent) => {
      const prefixed = performance.now() < pending.current;
      reset();
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.ctrlKey
        || event.metaKey || event.shiftKey || event.key.length !== 1) return;
      const key = event.key.toUpperCase();
      const index = pageTabKeys.indexOf(key);
      if (!prefixed && key !== goPrefix && index < 0) return;
      const target = event.target;
      if (!(target instanceof HTMLElement) || target.isContentEditable || target.closest(
        'input, textarea, select, [role="textbox"], [role="searchbox"], [role="combobox"], [role="spinbutton"]',
      )) return;
      if (document.documentElement.hasAttribute("data-oc-peek-open") || hasOpenMenuOrListbox()
        || document.querySelector('dialog[open], [role="dialog"]:not([aria-hidden="true"]), [role="alertdialog"]')) return;
      if (prefixed) {
        const command = commands.find(({ sequence }) => sequence === `${goPrefix} ${key}`);
        if (command) {
          event.preventDefault();
          command.run();
        }
      } else if (key === goPrefix) {
        event.preventDefault();
        pending.current = performance.now() + 1200;
      } else {
        const tab = document.querySelectorAll<HTMLElement>(pageTabSelector)[index];
        if (!tab || !tab.checkVisibility() || tab.matches(':disabled, [aria-disabled="true"]')) return;
        event.preventDefault();
        tab.focus();
        tab.click();
      }
    };
    window.addEventListener("keydown", navigate, true);
    window.addEventListener("blur", reset);
    window.addEventListener("pointerdown", reset);
    return () => {
      window.removeEventListener("keydown", navigate, true);
      window.removeEventListener("blur", reset);
      window.removeEventListener("pointerdown", reset);
    };
  }, [enabled, commands]);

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
          text: keys.map(listKeyLabel).join(" / "),
        }))} />
        <ShortcutGroup title={t("shell.goTo")} rows={[
          { label: t("shell.shortcutTab"), text: `${pageTabKeys[0]}–${pageTabKeys[8]}, ${pageTabKeys[9]}` },
          ...commands.flatMap(({ label, sequence }) => sequence
            ? [{ label, text: t("shell.shortcutSequence", { first: goPrefix, next: sequence.split(" ")[1] }) }]
            : []),
        ]} />
        <ShortcutGroup title={t("shell.shortcutPreview")} rows={Object.values(previewShortcuts).map(shellRow)} />
      </VStack>
    </InfoDialog>
  );
}

function CommandRow({ item }: { item: CommandItem }) {
  const aux = item.auxiliaryData;
  const shortcut = commandShortcut(item.id);
  return (
    <HStack gap={3} vAlign="center" className="oc-command-row" data-current={aux?.current || undefined}>
      {aux?.icon !== undefined && <Icon icon={aux.icon} size="sm" color="secondary" />}
      <Text as="span" type="label" className="oc-command-label">{item.label}</Text>
      {aux?.hint && <Text as="span" type="supporting" color="secondary">{aux.hint}</Text>}
      {shortcut && <kbd className="oc-command-shortcut oc-sb-kbd">{shortcut}</kbd>}
    </HStack>
  );
}

export function CommandMenu({
  commands,
  isOpen,
  onOpenChange,
  searchRecords,
}: {
  commands: readonly ShellCommand[];
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
  /** Finds records for the typed words; their groups follow the matching pages and commands. */
  searchRecords?: (query: string, signal: AbortSignal) => Promise<RecordCommand[]>;
}) {
  const { t } = useTranslation("shell-home");
  const byId = useMemo(() => new Map(commands.map((command) => [command.id, command])), [commands]);
  const foundRecords = useRef(new Map<string, RecordCommand>());
  const staticSource = useMemo(
    () => createStaticSource<CommandItem>(
      commands.map((command) => ({
        id: command.id,
        label: command.label,
        auxiliaryData: {
          group: command.group,
          icon: command.icon,
          hint: command.hint,
          current: Boolean(command.hint) && (command.id.startsWith("go:") || command.id.startsWith("theme:")),
          keywords: command.keywords ?? [],
        },
      })),
      { keywords: (item) => [item.auxiliaryData?.group ?? "", ...(item.auxiliaryData?.keywords ?? [])] },
    ),
    [commands],
  );
  const source = useMemo<SearchSource<CommandItem>>(() => {
    if (!searchRecords) return staticSource;
    let controller: AbortController | null = null;
    return {
      bootstrap: () => staticSource.bootstrap(),
      cancel() {
        controller?.abort();
        controller = null;
      },
      async search(query) {
        const local = await Promise.resolve(staticSource.search(query));
        const needle = query.trim();
        if (needle.length < RECORD_SEARCH_MIN) return local;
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
        return [
          ...local,
          ...records.map((record) => ({
            id: record.id,
            label: record.label,
            auxiliaryData: { group: record.group, icon: record.icon, hint: record.hint, keywords: [] },
          })),
        ];
      },
    };
  }, [staticSource, searchRecords]);

  // Astryx highlights nothing until an arrow key moves; Enter then picks the first result, as a launcher does.
  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Enter" || event.isComposing || event.keyCode === 229 || event.defaultPrevented) return;
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      const input = event.target;
      if (!(input instanceof HTMLInputElement) || !input.closest(".oc-command-menu")) return;
      if (input.getAttribute("aria-activedescendant")) return;
      const first = input.closest(".oc-command-menu")?.querySelector<HTMLElement>('[role="option"]:not([aria-disabled="true"])');
      if (!first) return;
      event.preventDefault();
      first.click();
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [isOpen]);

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

  return (
    <CommandPalette<CommandItem>
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      searchSource={source}
      label={t("shell.searchAndGoTo")}
      width="min(45rem, calc(100vw - 2 * var(--spacing-4)))"
      input={(
        <CommandPaletteInput
          placeholder={searchRecords ? t("shell.searchPagesRecordsAndCommands") : t("shell.searchPagesAndCommands")}
          label={searchRecords ? t("shell.searchPagesRecordsAndCommands") : t("shell.searchPagesAndCommands")}
        />
      )}
      footer={<CommandPaletteFooter className="oc-command-footer" />}
      emptySearchText={searchRecords ? t("shell.noPageRecordOrCommandMatches") : t("shell.noPageOrCommandMatches")}
      renderItem={(item) => <CommandRow item={item} />}
      onValueChange={handleValueChange}
      className="oc-command-menu"
    />
  );
}
