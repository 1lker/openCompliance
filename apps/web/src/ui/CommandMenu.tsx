import { Button } from "@astryxdesign/core/Button";
import { CommandPalette, CommandPaletteFooter, CommandPaletteInput } from "@astryxdesign/core/CommandPalette";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Kbd } from "@astryxdesign/core/Kbd";
import { Text } from "@astryxdesign/core/Text";
import { createStaticSource, type SearchableItem, type SearchSource } from "@astryxdesign/core/Typeahead";
import { useCallback, useEffect, useMemo, useRef, type ComponentProps, type ReactNode } from "react";

/**
 * The workspace command menu (DESIGN.md "Command menu"): `Mod+K` (⌘K on Apple platforms, Ctrl K elsewhere) or the
 * Search control in the rail opens one Astryx `CommandPalette` that goes to any page the rail offers the
 * member and runs the few shell commands (theme, sidebar). It holds no records and no page actions: every command is
 * something the rail or the account menu already does, so the menu adds a faster way in and no new place.
 */

type CommandIcon = ComponentProps<typeof Icon>["icon"];

export type ShellCommand = {
  id: string;
  label: string;
  /** The heading the command is listed under. Commands keep the order they are given in, group by group. */
  group: string;
  icon?: CommandIcon;
  /** Extra words that find the command, such as the rail group a page sits in. */
  keywords?: readonly string[];
  /** A short passive note at the end of the row, such as `Current`. */
  hint?: string;
  /**
   * A letter pressed with Mod (⌘ on Apple platforms, Ctrl elsewhere) that runs the command from anywhere in the shell,
   * shown as a key hint at the end of its row. Only `b` (sidebar) and `d` (light or dark) are in use (see "Command menu").
   */
  shortcut?: string;
  /** `via` says whether the menu or the shortcut ran it, so a command can move focus only when the menu took it. */
  run: (via?: "menu" | "shortcut") => void;
};

/** A record the menu found for the typed words (preview): it opens like a click on its row in the register. */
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

type CommandItem = SearchableItem<{ group: string; icon?: CommandIcon; hint?: string; shortcut?: string; keywords: readonly string[] }>;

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

export function isApplePlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  const platform = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform
    ?? navigator.platform;
  return /mac|iphone|ipad|ipod/i.test(platform);
}

/**
 * `Mod+K` (⌘K on Apple platforms, Ctrl K elsewhere) opens the menu while `enabled`. It does nothing, and leaves the key
 * to the browser and the focused field, while the menu is open (Escape closes it) or another modal holds focus.
 */
export function useCommandMenuShortcut(enabled: boolean, onOpen: () => void) {
  useEffect(() => {
    if (!enabled) return;
    const apple = isApplePlatform();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.shiftKey) return;
      if (event.key.toLowerCase() !== "k" && event.code !== "KeyK") return;
      if (apple ? !event.metaKey || event.ctrlKey : !event.ctrlKey || event.metaKey) return;
      if (isModalOpen()) return;
      event.preventDefault();
      onOpen();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled, onOpen]);
}

const EDITABLE_TARGET = '[contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]';

/**
 * Runs a command whose `shortcut` letter is pressed with Mod (⌘ on Apple platforms, Ctrl elsewhere), while `enabled`.
 * Like `Mod+K` it leaves the key alone while a modal (the menu itself, a form drawer, a dialog) holds focus, and in rich
 * text, where `Mod+B` is bold. A handled key is kept from the browser (`Ctrl+D` / `⌘D` would bookmark the page).
 */
export function useCommandShortcuts(commands: readonly ShellCommand[], enabled: boolean) {
  useEffect(() => {
    if (!enabled) return;
    const bound = commands.filter((command) => command.shortcut);
    if (bound.length === 0) return;
    const apple = isApplePlatform();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.shiftKey) return;
      if (apple ? !event.metaKey || event.ctrlKey : !event.ctrlKey || event.metaKey) return;
      const key = event.key.toLowerCase();
      const command = bound.find((candidate) => candidate.shortcut === key || event.code === `Key${candidate.shortcut!.toUpperCase()}`);
      if (!command) return;
      if (isModalOpen()) return;
      if (event.target instanceof Element && event.target.closest(EDITABLE_TARGET)) return;
      event.preventDefault();
      command.run("shortcut");
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [commands, enabled]);
}

/** `Ctrl B` / `⌘B` for a tooltip; `Control+B` / `Meta+B` for `aria-keyshortcuts`. */
export function modShortcutText(letter: string): string {
  return isApplePlatform() ? `⌘${letter.toUpperCase()}` : `Ctrl ${letter.toUpperCase()}`;
}

export function modShortcutAria(letter: string): string {
  return `${isApplePlatform() ? "Meta" : "Control"}+${letter.toUpperCase()}`;
}

function CommandRow({ item }: { item: CommandItem }) {
  const aux = item.auxiliaryData;
  return (
    <HStack gap={3} vAlign="center" className="oc-command-row">
      {aux?.icon !== undefined && <Icon icon={aux.icon} size="sm" color="secondary" />}
      <Text as="span" type="label" className="oc-command-label">{item.label}</Text>
      {aux?.hint && <Text as="span" type="supporting" color="secondary">{aux.hint}</Text>}
      {aux?.shortcut && (
        <span className="oc-command-shortcut oc-command-row-shortcut" aria-hidden="true"><Kbd keys={`mod+${aux.shortcut}`} /></span>
      )}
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
          shortcut: command.shortcut,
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
    window.requestAnimationFrame(() => command.run("menu"));
  }, [byId, onOpenChange]);

  return (
    <CommandPalette<CommandItem>
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      searchSource={source}
      label="Search and go to"
      width="var(--oc-dialog-width)"
      input={(
        <CommandPaletteInput
          placeholder={searchRecords ? "Search pages, records and commands" : "Search pages and commands"}
          label={searchRecords ? "Search pages, records and commands" : "Search pages and commands"}
        />
      )}
      footer={<CommandPaletteFooter className="oc-command-footer" />}
      emptySearchText={searchRecords ? "No page, record or command matches" : "No page or command matches"}
      renderItem={(item) => <CommandRow item={item} />}
      onValueChange={handleValueChange}
      className="oc-command-menu"
    />
  );
}

/**
 * The control that opens the command menu: an icon button with a tooltip in the rail (beside Collapse, or under Expand
 * when the rail is collapsed), and a full-width search row with its shortcut in the navigation drawer and sheet.
 */
function shortcutText(): string {
  return isApplePlatform() ? "⌘K" : "Ctrl K";
}

function shortcutAria(): string {
  return isApplePlatform() ? "Meta+K" : "Control+K";
}

export function CommandMenuTrigger({ compact, onOpen }: { compact: boolean; onOpen: () => void }): ReactNode {
  if (compact) {
    return (
      <Button
        label="Search"
        variant="ghost"
        size="sm"
        isIconOnly
        icon={<Icon icon="search" size="sm" />}
        tooltip={`Search and go to (${shortcutText()})`}
        aria-keyshortcuts={shortcutAria()}
        className="oc-command-trigger-icon"
        onClick={onOpen}
      />
    );
  }
  return (
    <Button
      label="Search"
      variant="secondary"
      size="sm"
      width="100%"
      icon={<Icon icon="search" size="sm" />}
      endContent={<span className="oc-command-shortcut" aria-hidden="true"><Kbd keys="mod+k" /></span>}
      className="oc-command-trigger"
      aria-keyshortcuts={shortcutAria()}
      onClick={onOpen}
    />
  );
}
