function isApplePlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  const platform = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform
    ?? navigator.platform;
  return /mac|iphone|ipad|ipod/i.test(platform);
}

const apple = isApplePlatform();
function modified(key: string, label: string) {
  return { key, label, text: apple ? `⌘${key}` : `Ctrl ${key}`, aria: apple ? `Meta+${key}` : `Control+${key}` };
}

// Register each binding once. Use the ShellCommand id for actions that also appear in Search.
// Contextual handlers (e.g. record previews) stay with the component that owns their scope.
export const searchShortcuts = {
  search: modified("K", "shell.searchAndGoTo"),
  "shell:rail": modified("B", "shell.toggle"),
  "shell:shortcuts": { text: "?", label: "shell.keyboardShortcuts" },
  menuMove: { text: "↑ ↓", label: "shell.moveInSearch" },
  menuSelect: { text: "Enter", label: "shell.selectInSearch" },
};

export const listShortcuts = [
  { action: "create", keys: ["c"], label: "listCreate" },
  { action: "filter", keys: ["f"], label: "listFilter" },
  { action: "search", keys: ["/"], label: "listSearch" },
  { action: "next", keys: ["j", "ArrowDown"], label: "listNextRow" },
  { action: "previous", keys: ["k", "ArrowUp"], label: "listPreviousRow" },
  { action: "open", keys: ["Enter"], label: "listOpenRow" },
  { action: "peek", keys: [" "], label: "listPeek" },
  { action: "select", keys: ["x"], label: "listToggleRow" },
  { action: "clear", keys: ["Escape"], label: "listClear" },
] as const;

export function listKeyLabel(key: string, space: string) {
  if (key === " ") return space;
  if (key === "ArrowDown") return "↓";
  if (key === "ArrowUp") return "↑";
  return key.length === 1 ? key.toUpperCase() : key;
}

export const previewShortcuts = {
  next: { text: "J", label: "shell.nextPreview" },
  previous: { text: "K", label: "shell.previousPreview" },
  close: { text: "Esc", label: "shell.closeSearchOrPreview" },
};

export const shortcuts = { ...searchShortcuts, ...previewShortcuts };

export function commandShortcut(id: string) {
  return Object.hasOwn(shortcuts, id) ? shortcuts[id as keyof typeof shortcuts].text : undefined;
}

export function matchesSearch(event: KeyboardEvent) {
  const { key } = shortcuts.search;
  return !event.shiftKey && (apple ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey)
    && (event.key.toUpperCase() === key || event.code === `Key${key}`);
}
