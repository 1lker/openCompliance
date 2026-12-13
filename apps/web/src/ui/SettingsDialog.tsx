import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import {
  Fragment,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type MouseEvent,
  type PointerEvent,
  type ReactNode,
} from "react";
import { useIsNarrow } from "./breakpoints";
import { hasOpenMenuOrListbox } from "./overlay/OverlayPresence";
import "./settings-dialog.css";

type ScrollOffset = { readonly path: readonly number[]; readonly top: number; readonly left: number };

/**
 * A still copy of the page a dialog opened over: its nodes with the live document's ids, names and busy marks taken
 * out, and the scroll offsets its scroll areas had (a detached copy cannot hold a scroll position).
 */
export type PageCopy = { readonly nodes: DocumentFragment; readonly scroll: readonly ScrollOffset[] };

/** Attributes that point at or claim something in the live document; a page copy drops them. */
const LIVE_ATTRIBUTES = [
  "id",
  "name",
  "for",
  "form",
  "autofocus",
  "aria-busy",
  "aria-controls",
  "aria-describedby",
  "aria-labelledby",
  "aria-owns",
  "aria-activedescendant",
  "data-oc-page-scroller",
] as const;

/** Copies the shell's main region as it is now, or returns null when there is none. */
export function copyShellMain(): PageCopy | null {
  const main = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
  if (!main) return null;
  const nodes = document.createDocumentFragment();
  const scroll: ScrollOffset[] = [];
  const walk = (element: Element, path: number[]) => {
    if (element.scrollTop > 0 || element.scrollLeft > 0) {
      scroll.push({ path, top: element.scrollTop, left: element.scrollLeft });
    }
    Array.from(element.children).forEach((child, index) => walk(child, [...path, index]));
  };
  Array.from(main.children).forEach((child, index) => {
    walk(child, [index]);
    nodes.appendChild(child.cloneNode(true));
  });
  for (const element of nodes.querySelectorAll("*")) {
    for (const attribute of LIVE_ATTRIBUTES) element.removeAttribute(attribute);
  }
  return { nodes, scroll };
}

function mountPageCopy(container: HTMLElement, copy: PageCopy): void {
  container.replaceChildren(copy.nodes.cloneNode(true));
  for (const { path, top, left } of copy.scroll) {
    const [first = 0, ...rest] = path;
    let node: Element | undefined = container.children[first];
    for (const index of rest) node = node?.children[index];
    if (node) {
      node.scrollTop = top;
      node.scrollLeft = left;
    }
  }
}

export type SettingsDialogSection = {
  readonly id: string;
  readonly label: string;
  readonly href: string;
  /** The list group the section belongs to; groups are split by a short divider, with no title. */
  readonly group: string;
  /** The section opens as its own page: it sits at the foot of the list and its link leaves the dialog. */
  readonly opensAsPage?: boolean;
};

const FOCUSABLE = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type=\"hidden\"])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex=\"-1\"])",
].join(", ");

function focusableIn(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
    (element) => !element.closest("[inert], [hidden]") && element.getClientRects().length > 0,
  );
}

export type SettingsDialogProps = {
  /** The sections the signed-in member may open, in list order. */
  sections: readonly SettingsDialogSection[];
  /** The order of the list's groups. */
  groupOrder: readonly string[];
  /** The section on show; undefined while the address resolves to a section. */
  activeId: string | undefined;
  /** Still copy of the page the dialog opened over, drawn dimmed behind it. */
  pageBehind: PageCopy | null;
  /**
   * Which level a full-screen sheet (below 640 px) opens on: the section list when Settings was opened from a page,
   * the section itself when its address was loaded directly.
   */
  initialSheetLevel: "list" | "section";
  /** Closes the dialog: the ×, Escape, or a press on the dimmed area. */
  onClose: () => void;
  /** The section on show, as a settings page. */
  children: ReactNode;
};

/**
 * Settings as a large dialog over the page the person was on (IAN-897), measured on claude.ai's own Settings:
 * a header row with the title and a close button, a list of sections on the left (search, three groups split by
 * short dividers), and the section on the right, scrolling inside the dialog. Below 640 px it is a full-screen sheet
 * that shows the list first and the section after it, with a back row.
 */
export function SettingsDialog({
  sections,
  groupOrder,
  activeId,
  pageBehind,
  initialSheetLevel,
  onClose,
  children,
}: SettingsDialogProps) {
  const isSheet = useIsNarrow();
  const titleId = useId();
  const layerRef = useRef<HTMLDivElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const pageBehindRef = useRef<HTMLDivElement>(null);
  const pressStartedOnLayer = useRef(false);
  const [query, setQuery] = useState("");
  const [sheetLevel, setSheetLevel] = useState<"list" | "section">(initialSheetLevel);
  const [shownSection, setShownSection] = useState(activeId);
  if (shownSection !== activeId) {
    setShownSection(activeId);
    if (activeId !== undefined && shownSection !== undefined) setSheetLevel("section");
  }

  useLayoutEffect(() => {
    const container = pageBehindRef.current;
    if (!container) return;
    if (pageBehind) mountPageCopy(container, pageBehind);
    else container.replaceChildren();
  }, [pageBehind]);

  // Focus moves into the dialog when it opens, unless a section has already put it on one of its own controls.
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || dialog.contains(document.activeElement)) return;
    dialog.focus({ preventScroll: true });
  }, []);

  const filtered = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase();
    return needle ? sections.filter((section) => section.label.toLocaleLowerCase().includes(needle)) : sections;
  }, [query, sections]);

  const groups = useMemo(
    () =>
      groupOrder
        .map((group) => ({ group, items: filtered.filter((section) => section.group === group && !section.opensAsPage) }))
        .filter((entry) => entry.items.length > 0),
    [filtered, groupOrder],
  );
  const pages = useMemo(() => filtered.filter((section) => section.opensAsPage), [filtered]);

  const handleKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      const dialog = dialogRef.current;
      // Keys pressed in a peek, drawer or menu a section opened reach here through React; those layers own them.
      if (!dialog || event.defaultPrevented || !dialog.contains(event.target as Node)) return;
      if (event.key === "Escape") {
        if (hasOpenMenuOrListbox()) return;
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab") return;
      const focusable = focusableIn(dialog);
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      if (event.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    },
    [onClose],
  );

  const handlePointerDown = (event: PointerEvent<HTMLDivElement>) => {
    pressStartedOnLayer.current = event.target === layerRef.current;
  };
  const handleLayerClick = (event: MouseEvent<HTMLDivElement>) => {
    const onLayer = event.target === layerRef.current && pressStartedOnLayer.current;
    pressStartedOnLayer.current = false;
    if (onLayer) onClose();
  };

  const showsList = !isSheet || sheetLevel === "list";
  const showsSection = !isSheet || sheetLevel === "section";

  const closeButton = (
    <IconButton label="Close settings" icon={<Icon icon="close" />} variant="ghost" onClick={onClose} />
  );

  const title = (
    <Text as="h2" type="large" id={titleId}>
      Settings
    </Text>
  );

  const nav = showsList ? (
    <nav aria-label="Settings sections" className="oc-settings-dialog-nav">
      <TextInput
        type="search"
        label="Search settings"
        isLabelHidden
        placeholder="Search"
        startIcon="search"
        value={query}
        onChange={(value) => setQuery(value)}
      />
      {groups.length === 0 && pages.length === 0 ? (
        <div className="oc-settings-dialog-nav-empty">
          <Text color="secondary">No settings match</Text>
        </div>
      ) : (
        groups.map(({ group, items }, index) => (
          <Fragment key={group}>
            {index > 0 && (
              <div className="oc-settings-dialog-nav-divider">
                <Divider />
              </div>
            )}
            <List density="compact">
              {items.map((section) => {
                const isSelected = section.id === activeId && !(isSheet && sheetLevel === "list");
                return (
                  <ListItem
                    key={section.id}
                    label={<Text>{section.label}</Text>}
                    href={section.href}
                    isSelected={isSelected}
                    aria-current={isSelected ? "page" : undefined}
                    onClick={
                      isSheet && section.id === activeId
                        ? (event) => {
                            event.preventDefault();
                            setSheetLevel("section");
                          }
                        : undefined
                    }
                  />
                );
              })}
            </List>
          </Fragment>
        ))
      )}
      {pages.length > 0 && (
        <div className="oc-settings-dialog-nav-foot">
          <List density="compact">
            {pages.map((section) => (
              <ListItem key={section.id} label={<Text>{section.label}</Text>} href={section.href} />
            ))}
          </List>
        </div>
      )}
    </nav>
  ) : null;

  return (
    <>
      <div ref={pageBehindRef} className="oc-settings-page-behind" inert aria-hidden="true" />
      <div
        ref={layerRef}
        className="oc-settings-layer"
        data-sheet={isSheet ? "true" : undefined}
        onPointerDown={handlePointerDown}
        onClick={handleLayerClick}
      >
        <div
          ref={dialogRef}
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          tabIndex={-1}
          className="oc-settings-dialog"
          onKeyDown={handleKeyDown}
        >
          <div className="oc-settings-dialog-header">
            {isSheet && sheetLevel === "section" ? (
              <Button
                label="Settings"
                variant="ghost"
                icon={<Icon icon="chevronLeft" />}
                onClick={() => setSheetLevel("list")}
              />
            ) : title}
            {isSheet && sheetLevel === "section" && <span hidden>{title}</span>}
            {closeButton}
          </div>
          <div className="oc-settings-dialog-body">
            {nav}
            <div className="oc-settings-dialog-pane" hidden={!showsSection}>
              {children}
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
