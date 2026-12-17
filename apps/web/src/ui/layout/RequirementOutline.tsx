import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useMemo, useState, type KeyboardEvent, type ReactNode } from "react";
import { formatCount } from "../format";
import { RequirementCode } from "./TextHelpers";
import "./requirement-outline.css";

export type OutlineItem = {
  id: string;
  code: string;
  title: string;
  /** What stands after the title: a requirement's readiness or coverage. */
  status?: ReactNode;
  isSelected?: boolean;
  /** Opens the item's own detail; without it the line is plain text. */
  onOpen?: () => void;
  children?: OutlineItem[];
};

export type RequirementOutlineProps = {
  items: OutlineItem[];
  "aria-label": string;
  /** Every section open: a search or filter has already cut the list to what matches. */
  isFiltered?: boolean;
  /** Names the list (a framework), so the sections a person opened are still open when the list is drawn again. */
  stateKey?: string;
};

/** The open sections of each named list, kept while the page lives. */
const remembered = new Map<string, Set<string>>();

function leafCount(item: OutlineItem): number {
  if (!item.children?.length) return 1;
  let total = 0;
  for (const child of item.children) total += leafCount(child);
  return total;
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

function defaultOpen(items: OutlineItem[]): Set<string> {
  const open = new Set<string>();
  const walk = (siblings: OutlineItem[], first: boolean) => {
    siblings.forEach((item, index) => {
      if (!item.children?.length) return;
      const isOpen = (first && index === 0) || holdsSelected(item);
      if (isOpen) open.add(item.id);
      walk(item.children, isOpen && first && index === 0);
    });
  };
  walk(items, true);
  return open;
}

function Section({ item, depth, open, isFiltered, onToggle }: {
  item: OutlineItem;
  depth: number;
  open: Set<string>;
  isFiltered: boolean;
  onToggle: (id: string) => void;
}) {
  const isOpen = isFiltered || open.has(item.id);
  const label = (
    <>
      <span className="oc-outline-code"><RequirementCode>{item.code}</RequirementCode></span>
      <span className="oc-outline-title">{item.title}</span>
    </>
  );
  const chevron = <Icon icon={isOpen ? "chevronDown" : "chevronRight"} size="sm" color="secondary" />;
  return (
    <li className="oc-outline-section" data-depth={Math.min(depth, 2)} data-open={isOpen || undefined} data-section-id={item.id}>
      <div className="oc-outline-head" data-current={item.isSelected || undefined}>
        {item.onOpen ? (
          <>
            <button type="button" className="oc-outline-toggle" aria-expanded={isOpen} aria-label={item.title} onClick={() => onToggle(item.id)}>
              {chevron}
            </button>
            <button type="button" className="oc-outline-head-main" data-tree-id={item.id} aria-current={item.isSelected ? "true" : undefined} onClick={item.onOpen}>
              {label}
            </button>
          </>
        ) : (
          <button type="button" className="oc-outline-head-main" aria-expanded={isOpen} onClick={() => onToggle(item.id)}>
            {chevron}
            {label}
          </button>
        )}
        <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(leafCount(item))}</Text>
      </div>
      {isOpen && <OutlineList items={item.children ?? []} depth={depth + 1} open={open} isFiltered={isFiltered} onToggle={onToggle} />}
    </li>
  );
}

function OutlineList({ items, depth, open, isFiltered, onToggle }: {
  items: OutlineItem[];
  depth: number;
  open: Set<string>;
  isFiltered: boolean;
  onToggle: (id: string) => void;
}) {
  return (
    <ul className="oc-outline-list" data-depth={Math.min(depth, 2)}>
      {items.map((item) => item.children?.length
        ? <Section key={item.id} item={item} depth={depth} open={open} isFiltered={isFiltered} onToggle={onToggle} />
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
export function RequirementOutline({ items, isFiltered = false, stateKey, ...rest }: RequirementOutlineProps) {
  const [open, setOpen] = useState(() => (stateKey && remembered.get(stateKey)) || defaultOpen(items));
  useEffect(() => {
    if (stateKey) remembered.set(stateKey, open);
  }, [stateKey, open]);
  const selectedPath = useMemo(() => {
    const path: string[] = [];
    const walk = (siblings: OutlineItem[]): boolean => siblings.some((item) => {
      if (item.isSelected) return true;
      if (item.children && walk(item.children)) {
        path.push(item.id);
        return true;
      }
      return false;
    });
    walk(items);
    return path.join("\n");
  }, [items]);
  // The sections that hold the open requirement open with it.
  useEffect(() => {
    if (!selectedPath) return;
    setOpen((current) => {
      const ids = selectedPath.split("\n").filter((id) => !current.has(id));
      return ids.length ? new Set([...current, ...ids]) : current;
    });
  }, [selectedPath]);
  const toggle = (id: string) => setOpen((current) => {
    const next = new Set(current);
    if (!next.delete(id)) next.add(id);
    return next;
  });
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
    if (!section || !id || isFiltered) return;
    if ((event.key === "ArrowRight") === (section.dataset.open === undefined)) {
      event.preventDefault();
      toggle(id);
    }
  };
  return (
    <nav className="oc-outline" aria-label={rest["aria-label"]} onKeyDown={onKeyDown}>
      <OutlineList items={items} depth={0} open={open} isFiltered={isFiltered} onToggle={toggle} />
    </nav>
  );
}
