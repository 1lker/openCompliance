import { Button } from "@astryxdesign/core/Button";
import { CommandPalette, CommandPaletteFooter, CommandPaletteInput } from "@astryxdesign/core/CommandPalette";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Kbd } from "@astryxdesign/core/Kbd";
import { Text } from "@astryxdesign/core/Text";
import { createStaticSource, type SearchableItem } from "@astryxdesign/core/Typeahead";
import { useCallback, useEffect, useMemo, type ComponentProps, type ReactNode } from "react";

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
  run: () => void;
};

type CommandItem = SearchableItem<{ group: string; icon?: CommandIcon; hint?: string; keywords: readonly string[] }>;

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

function isApplePlatform(): boolean {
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

function CommandRow({ item }: { item: CommandItem }) {
  const aux = item.auxiliaryData;
  return (
    <HStack gap={3} vAlign="center" className="oc-command-row">
      {aux?.icon !== undefined && <Icon icon={aux.icon} size="sm" color="secondary" />}
      <Text as="span" type="label" className="oc-command-label">{item.label}</Text>
      {aux?.hint && <Text as="span" type="supporting" color="secondary">{aux.hint}</Text>}
    </HStack>
  );
}

export function CommandMenu({
  commands,
  isOpen,
  onOpenChange,
}: {
  commands: readonly ShellCommand[];
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
}) {
  const byId = useMemo(() => new Map(commands.map((command) => [command.id, command])), [commands]);
  const source = useMemo(
    () => createStaticSource<CommandItem>(
      commands.map((command) => ({
        id: command.id,
        label: command.label,
        auxiliaryData: { group: command.group, icon: command.icon, hint: command.hint, keywords: command.keywords ?? [] },
      })),
      { keywords: (item) => [item.auxiliaryData?.group ?? "", ...(item.auxiliaryData?.keywords ?? [])] },
    ),
    [commands],
  );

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
    onOpenChange(false);
    if (!command) return;
    // Run after the palette has closed and handed focus back, so a navigation's own focus move wins.
    window.requestAnimationFrame(() => command.run());
  }, [byId, onOpenChange]);

  return (
    <CommandPalette<CommandItem>
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      searchSource={source}
      label="Search and go to"
      width="var(--oc-dialog-width)"
      input={<CommandPaletteInput placeholder="Search pages and commands" label="Search pages and commands" />}
      footer={<CommandPaletteFooter className="oc-command-footer" />}
      emptySearchText="No page or command matches"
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
