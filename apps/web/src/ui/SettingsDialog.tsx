import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { SideNav, SideNavItem, SideNavSection } from "@astryxdesign/core/SideNav";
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
import { useIsAutoHeightViewport, useIsNarrow } from "./breakpoints";
import type { OcIconName } from "./icons";
import { DRAWER_CLOSING_ATTR, hasOpenMenuOrListbox } from "./overlay/OverlayPresence";
import { PeekPaneProvider } from "./overlay/PeekPane";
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

/** The header row the shell draws at the top of its main region (sidebar trigger and crumb). */
const SHELL_HEADER = ".oc-inset-header";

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
  // The shell's own header row stays live above the page, so the copy leaves it out: copied, it would draw twice.
  const page = Array.from(main.children).filter((child) => !child.matches(SHELL_HEADER));
  page.forEach((child, index) => {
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
  readonly icon: IconName | OcIconName;
  /** The list group the section belongs to; groups are split by a short divider, with no visible title. */
  readonly group: string;
  /** The section opens as its own page: it sits at the foot of the list, marked as a link that leaves the dialog. */
  readonly opensAsPage?: boolean;
};

export type SettingsDialogGroup = {
  readonly id: string;
  /** The group's name for screen readers; the list draws only the divider. */
  readonly label: string;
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
  language?: string;
  /** The list's groups, in order. */
  groups: readonly SettingsDialogGroup[];
  /** The section on show; undefined while the address resolves to a section. */
  activeId: string | undefined;
  /** Still copy of the page the dialog opened over, drawn dimmed behind it. */
  pageBehind: PageCopy | null;
  /** A live page drawn dimmed and inert behind the dialog when there is no page it opened over; none behind the sheet. */
  liveBehind?: ReactNode;
  /**
   * Which level a full-screen sheet (below 640 px) opens on: the section list when Settings itself was opened from a
   * page, the section itself when a link or a loaded address named that section.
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
const LAYER_SELECTOR = 'dialog, [role="dialog"], [role="alertdialog"]';
const CLOSING_LAYER_SELECTOR = `[data-oc-dialog-closing="true"], [${DRAWER_CLOSING_ATTR}="true"]`;

/**
 * A peek, drawer or dialog open over Settings; the still copy of the page behind is inert and does not count.
 * A peek or drawer is a popover `<dialog>` without `open`, drawn a moment before it reaches the top layer.
 */
function hasOpenLayerOver(): boolean {
  for (const layer of document.querySelectorAll("dialog")) {
    if (layer.closest("[inert]") || layer.matches(CLOSING_LAYER_SELECTOR)) continue;
    if (layer.hasAttribute("open") || layer.getClientRects().length > 0) return true;
  }
  return false;
}

export function SettingsDialog({
  sections,
  groups: groupList,
  language,
  activeId,
  pageBehind,
  liveBehind,
  initialSheetLevel,
  onClose,
  children,
}: SettingsDialogProps) {
  const { t, i18n } = useTranslation(undefined, { lng: language });
  const locale = language ?? i18n.language;
  const isSheet = useIsNarrow();
  // Where a page unpins its header and leaves the scrolling to what holds it, the pane is what scrolls.
  const paneScrolls = useIsAutoHeightViewport();
  const titleId = useId();
  const layerRef = useRef<HTMLDivElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const pageBehindRef = useRef<HTMLDivElement>(null);
  const pressStartedOnLayer = useRef(false);
  const [query, setQuery] = useState("");
  const [paneElement, setPaneElement] = useState<HTMLDivElement | null>(null);
  // A record open in the pane has its own back row to the section; the sheet then shows no second one.
  const [isPeekOpen, setIsPeekOpen] = useState(false);
  const activeLabel = sections.find((section) => section.id === activeId)?.label ?? t("settings.title");
  const [sheetLevel, setSheetLevel] = useState<"list" | "section">(initialSheetLevel);
  const [shownSection, setShownSection] = useState(activeId);
  if (shownSection !== activeId) {
    setShownSection(activeId);
    if (activeId !== undefined && shownSection !== undefined) setSheetLevel("section");
  }

  // Another section starts at its top, as a page does.
  useLayoutEffect(() => {
    if (paneElement) paneElement.scrollTop = 0;
  }, [activeId, paneElement]);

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
    const needle = query.trim().toLocaleLowerCase(locale);
    return needle ? sections.filter((section) => section.label.toLocaleLowerCase(locale).includes(needle)) : sections;
  }, [query, sections, locale]);

  const groups = useMemo(
    () =>
      groupList
        .map((group) => ({
          group,
          items: filtered.filter((section) => section.group === group.id && !section.opensAsPage),
        }))
        .filter((entry) => entry.items.length > 0),
    [filtered, groupList],
  );
  const pages = useMemo(() => filtered.filter((section) => section.opensAsPage), [filtered]);

  const handleKeyDown = useCallback(
    (event: KeyboardEvent<HTMLDivElement>) => {
      const dialog = dialogRef.current;
      // Keys pressed in a peek, drawer, confirm or menu a section opened reach here through React; those layers own them.
      if (!dialog || event.defaultPrevented || !dialog.contains(event.target as Node)) return;
      if ((event.target as Element).closest(LAYER_SELECTOR) !== dialog) return;
      if (event.key === "Escape") {
        // Let the focused info button's tooltip handle Escape before closing Settings.
        const controlled = (event.target as Element).getAttribute("aria-controls");
        if (controlled && document.getElementById(controlled)?.getAttribute("role") === "tooltip") return;
        if (hasOpenMenuOrListbox() || hasOpenLayerOver()) return;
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
    <IconButton label={t("settings.close")} icon={<Icon icon="close" />} variant="ghost" onClick={onClose} />
  );

  const title = (
    <Text as="h2" type="large" id={titleId}>
      {t("settings.title")}
    </Text>
  );

  const nav = showsList ? (
    <SideNav
      aria-label={t("settings.navigation")}
      className="oc-settings-dialog-nav"
      topContent={(
        <TextInput
          type="search"
          label={t("settings.search")}
          isLabelHidden
          placeholder={t("settings.placeholder")}
          startIcon="search"
          value={query}
          onChange={(value) => setQuery(value)}
        />
      )}
      footer={pages.length > 0 ? (
        <div className="oc-settings-dialog-nav-foot">
          {pages.map((section) => (
            <SideNavItem
              key={section.id}
              label={section.label}
              href={section.href}
              size={isSheet ? "lg" : "md"}
              icon={<Icon icon={section.icon} size="sm" color="primary" />}
              endContent={<Icon icon="externalLink" size="sm" color="secondary" />}
              className="oc-settings-nav-item"
            />
          ))}
        </div>
      ) : undefined}
    >
      {groups.length === 0 && pages.length === 0 ? (
        <div className="oc-settings-dialog-nav-empty">
          <Text color="secondary">{t("settings.empty")}</Text>
        </div>
      ) : (
        groups.map(({ group, items }, index) => (
          <Fragment key={group.id}>
            {index > 0 && (
              <div className="oc-settings-dialog-nav-divider">
                <Divider />
              </div>
            )}
            <SideNavSection title={group.label} isHeaderHidden>
              {items.map((section) => {
                const isSelected = section.id === activeId && !(isSheet && sheetLevel === "list");
                return (
                  <SideNavItem
                    key={section.id}
                    label={section.label}
                    href={section.href}
                    size={isSheet ? "lg" : "md"}
                    icon={<Icon icon={section.icon} size="sm" color="primary" />}
                    isSelected={isSelected}
                    className="oc-settings-nav-item"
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
            </SideNavSection>
          </Fragment>
        ))
      )}
    </SideNav>
  ) : null;

  return (
    <>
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
          lang={locale}
          aria-modal="true"
          aria-labelledby={titleId}
          tabIndex={-1}
          className="oc-settings-dialog"
          onKeyDown={handleKeyDown}
        >
          <div className="oc-settings-dialog-header">
            {isSheet && sheetLevel === "section" && !isPeekOpen ? (
              <Button
                label={t("settings.title")}
                variant="ghost"
                icon={<Icon icon="chevronLeft" />}
                onClick={() => setSheetLevel("list")}
              />
            ) : title}
            {isSheet && sheetLevel === "section" && !isPeekOpen && <span hidden>{title}</span>}
            {closeButton}
          </div>
          <div className="oc-settings-dialog-body">
            {nav}
            <div
              ref={setPaneElement}
              className="oc-settings-dialog-pane"
              data-scrolls={paneScrolls ? "true" : undefined}
              hidden={!showsSection}
            >
              <PeekPaneProvider element={paneElement} backLabel={activeLabel} onPeekOpenChange={setIsPeekOpen}>
                {children}
              </PeekPaneProvider>
            </div>
          </div>
        </div>
      </div>
      {/* After the dialog, so a lookup of the first heading or scroll area on the page finds the section's. */}
      <div ref={pageBehindRef} className="oc-settings-page-behind" inert aria-hidden="true" />
      {/* A full-screen sheet covers the whole window, so it draws no live page behind it. */}
      {liveBehind && !pageBehind && !isSheet && (
        <div className="oc-settings-page-behind" inert aria-hidden="true">
          {liveBehind}
        </div>
      )}
    </>
  );
}
