import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { FoldVertical, UnfoldVertical } from "lucide-react";
import { useEffect, useMemo, useState, type KeyboardEvent, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatCount } from "../format";
import { RequirementCode } from "./TextHelpers";
import "./requirement-outline.css";

export type OutlineItem = {
  id: string;
  code: string;
  title: string;
  /** A requirement that counts, also when it holds others; without it the item is only a heading. */
  isRequirement?: boolean;
  /** What stands after the title: a requirement's readiness or coverage. */
  status?: ReactNode;
  isSelected?: boolean;
  /** Opens the item's own detail; without it the line is plain text. */
  onOpen?: () => void;
  children?: OutlineItem[];
};

export type RequirementOutlineProps = {
  items: OutlineItem[];
  /** The full-page tree shares its expand action with search and filters. */
  toolbar?: (expand?: ReactNode) => ReactNode;
  "aria-label": string;
  /** Every section open: a search or filter has already cut the list to what matches. */
  isFiltered?: boolean;
  /** Names the list (a framework), so the sections a person opened are still open when the list is drawn again. */
  stateKey?: string;
};

/** The open sections of each named list, kept while the page lives. */
const remembered = new Map<string, Set<string>>();

function requirementCount(item: OutlineItem): number {
  let total = item.isRequirement ? 1 : 0;
  for (const child of item.children ?? []) total += requirementCount(child);
  return total;
}

/** The sections above the selected item, which open with it. */
function selectedPath(items: OutlineItem[]): string[] {
  for (const item of items) {
    if (item.isSelected) return [];
    if (item.children && holdsSelected(item)) return [item.id, ...selectedPath(item.children)];
  }
  return [];
}

function holdsSelected(item: OutlineItem): boolean {
  return Boolean(item.isSelected) || Boolean(item.children?.some(holdsSelected));
}

function OutlineLine({ item }: { item: OutlineItem }) {
  const body = (
    <>
      <span className="oc-outline-code"><RequirementCode>{item.code}</RequirementCode></span>
      <span className="oc-outline-title">{item.title}</span>
      {item.status ? <span className="oc-outline-status">{item.status}</span> : null}
    </>
  );
  return (
    <li className="oc-outline-row">
      {item.onOpen ? (
        <button type="button" className="oc-outline-line" data-tree-id={item.id} aria-current={item.isSelected ? "true" : undefined} onClick={item.onOpen}>
          {body}
        </button>
      ) : (
        <div className="oc-outline-line">{body}</div>
      )}
    </li>
  );
}

function sectionIds(items: OutlineItem[]): string[] {
  return items.flatMap((item) => item.children?.length ? [item.id, ...sectionIds(item.children)] : []);
}

/** The first section, and the first one inside it. */
function defaultOpen(items: OutlineItem[]): string[] {
  const first = items.find((item) => item.children?.length);
  return first ? [first.id, ...defaultOpen(first.children ?? [])] : [];
}

function Section({ item, depth, isSectionOpen, onToggle }: {
  item: OutlineItem;
  depth: number;
  isSectionOpen: (id: string) => boolean;
  onToggle: (id: string) => void;
}) {
  const isOpen = isSectionOpen(item.id);
  const chevron = <span className="oc-outline-chevron"><Icon icon={isOpen ? "chevronDown" : "chevronRight"} size="sm" color="secondary" /></span>;
  return (
    <li className="oc-outline-section" data-depth={Math.min(depth, 2)} data-open={isOpen || undefined} data-section-id={item.id}>
      <div className="oc-outline-head" data-current={item.isSelected || undefined}>
        {item.onOpen && (
          <button type="button" className="oc-outline-toggle" aria-expanded={isOpen} aria-label={`${item.code} ${item.title}`} onClick={() => onToggle(item.id)}>
            {chevron}
          </button>
        )}
        <Tooltip content={item.title} touchTrigger={item.onOpen ? "auto" : "tap"}>
          <button
            type="button"
            className="oc-outline-head-main"
            data-tree-id={item.onOpen ? item.id : undefined}
            aria-current={item.isSelected ? "true" : undefined}
            aria-expanded={item.onOpen ? undefined : isOpen}
            onClick={item.onOpen ?? (() => onToggle(item.id))}
          >
            {!item.onOpen && chevron}
            <span className="oc-outline-label">
              <span className="oc-outline-code"><RequirementCode>{item.code}</RequirementCode></span>{" "}
              <span className="oc-outline-title">{item.title}</span>
            </span>
            {item.status ? <span className="oc-outline-status">{item.status}</span> : null}
          </button>
        </Tooltip>
        <span className="oc-outline-count">
          <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(requirementCount(item))}</Text>
        </span>
      </div>
      {isOpen && <OutlineList items={item.children ?? []} depth={depth + 1} isSectionOpen={isSectionOpen} onToggle={onToggle} />}
    </li>
  );
}

function OutlineList({ items, depth, isSectionOpen, onToggle }: {
  items: OutlineItem[];
  depth: number;
  isSectionOpen: (id: string) => boolean;
  onToggle: (id: string) => void;
}) {
  return (
    <ul className="oc-outline-list" data-depth={Math.min(depth, 2)}>
      {items.map((item) => item.children?.length
        ? <Section key={item.id} item={item} depth={depth} isSectionOpen={isSectionOpen} onToggle={onToggle} />
        : <OutlineLine key={item.id} item={item} />)}
    </ul>
  );
}

/**
 * A framework's requirements under their sections, for the framework preview and the framework page (DESIGN.md
 * pattern 14). A section is a heading that folds, with the number of requirements it holds; a requirement is one line
 * with its code in a column of its own. No level is drawn as a vertical rule and what a section holds steps in once:
 * the codes carry the rest of the depth. It opens on the first section, so a long framework starts as an overview.
 *
 * Up and Down move between the headings and requirements that take focus, Right opens a folded section and Left
 * folds an open one.
 */
export function RequirementOutline({ items, isFiltered = false, stateKey, toolbar, ...rest }: RequirementOutlineProps) {
  const { t } = useTranslation("controls-frameworks");
  const sections = useMemo(() => sectionIds(items), [items]);
  const path = useMemo(() => selectedPath(items), [items]);
  const pathKey = path.join("\n");
  const [open, setOpen] = useState(() => new Set([...((stateKey && remembered.get(stateKey)) || defaultOpen(items)), ...path]));
  // While a search or filter is on every section starts open, and what a person folds then is forgotten with it.
  const [folded, setFolded] = useState<ReadonlySet<string>>(new Set());
  const [seen, setSeen] = useState({ pathKey, isFiltered });
  // Set while rendering, not in an effect, so a requirement opened from a link is drawn before the page scrolls to it.
  if (seen.pathKey !== pathKey || seen.isFiltered !== isFiltered) {
    setSeen({ pathKey, isFiltered });
    setFolded(seen.isFiltered === isFiltered ? new Set([...folded].filter((id) => !path.includes(id))) : new Set());
    setOpen(new Set([...open, ...path]));
  }
  useEffect(() => {
    if (stateKey) remembered.set(stateKey, open);
  }, [stateKey, open]);
  const isSectionOpen = (id: string) => isFiltered ? !folded.has(id) : open.has(id);
  const allOpen = sections.every(isSectionOpen);
  const ActionIcon = allOpen ? FoldVertical : UnfoldVertical;
  const toggleAll = () => {
    if (isFiltered) setFolded(new Set(allOpen ? sections : []));
    else setOpen(new Set(allOpen ? [] : sections));
  };
  const toggle = (id: string) => {
    const flip = (current: ReadonlySet<string>) => {
      const next = new Set(current);
      if (!next.delete(id)) next.add(id);
      return next;
    };
    if (isFiltered) setFolded(flip);
    else setOpen(flip);
  };
  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    const target = event.target instanceof HTMLElement ? event.target.closest("button") : null;
    if (!target || event.altKey || event.ctrlKey || event.metaKey) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      const buttons = [...event.currentTarget.querySelectorAll<HTMLElement>("button")];
      const next = buttons[buttons.indexOf(target) + (event.key === "ArrowDown" ? 1 : -1)];
      if (!next) return;
      event.preventDefault();
      next.focus();
      return;
    }
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
    const section = target.closest<HTMLElement>(".oc-outline-head")?.parentElement;
    const id = section?.dataset.sectionId;
    if (!section || !id) return;
    if ((event.key === "ArrowRight") === (section.dataset.open === undefined)) {
      event.preventDefault();
      toggle(id);
    }
  };
  const expand = sections.length > 0 ? (
    <Button
      variant="ghost"
      icon={<ActionIcon size={16} aria-hidden="true" />}
      label={allOpen ? t("collapseAll") : t("expandAll")}
      aria-expanded={allOpen}
      onClick={toggleAll}
    />
  ) : undefined;
  return (
    <>
      {toolbar && <div className="oc-outline-toolbar">{toolbar(expand)}</div>}
      {items.length > 0 && (
        <nav className="oc-outline" data-register={toolbar ? "true" : undefined} aria-label={rest["aria-label"]} onKeyDown={onKeyDown}>
          {!toolbar && expand && <div className="oc-outline-actions">{expand}</div>}
          <OutlineList items={items} depth={0} isSectionOpen={isSectionOpen} onToggle={toggle} />
        </nav>
      )}
    </>
  );
}
