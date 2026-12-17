import { Icon } from "@astryxdesign/core/Icon";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useMemo, useState, type ReactNode } from "react";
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

export type OutlineVariant = "sections" | "panes" | "flat";

export type RequirementOutlineProps = {
  items: OutlineItem[];
  "aria-label": string;
  variant?: OutlineVariant;
  /** Every section open: a search or filter has already cut the list to what matches. */
  isFiltered?: boolean;
  /** Label of the section picker (`panes` below its rail width, `flat` jump menu). */
  sectionLabel?: string;
};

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
    <li className="oc-outline-row" data-tree-id={item.id}>
      {item.onOpen ? (
        <button type="button" className="oc-outline-line" aria-current={item.isSelected ? "true" : undefined} onClick={item.onOpen}>
          {body}
        </button>
      ) : (
        <div className="oc-outline-line">{body}</div>
      )}
    </li>
  );
}

/* ── Sections: every section folds, with its requirement count ── */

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
    <li className="oc-outline-section" data-depth={Math.min(depth, 2)} data-open={isOpen || undefined} data-tree-id={item.id}>
      <div className="oc-outline-head" data-current={item.isSelected || undefined}>
        {item.onOpen ? (
          <>
            <button type="button" className="oc-outline-toggle" aria-expanded={isOpen} aria-label={item.title} onClick={() => onToggle(item.id)}>
              {chevron}
            </button>
            <button type="button" className="oc-outline-head-main" aria-current={item.isSelected ? "true" : undefined} onClick={item.onOpen}>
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

function SectionsOutline({ items, isFiltered, label }: { items: OutlineItem[]; isFiltered: boolean; label: string }) {
  const [open, setOpen] = useState(() => defaultOpen(items));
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
  // The section that holds the open requirement opens with it.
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
  return (
    <nav className="oc-outline" data-variant="sections" aria-label={label}>
      <OutlineList items={items} depth={0} open={open} isFiltered={isFiltered} onToggle={toggle} />
    </nav>
  );
}

/* ── Flat groups (shared by `panes` and `flat`) ── */

type Group = { key: string; path: OutlineItem[]; lines: OutlineItem[] };

function groupsOf(items: OutlineItem[], path: OutlineItem[] = []): Group[] {
  const groups: Group[] = [];
  const lines = items.filter((item) => !item.children?.length);
  if (lines.length || (path.length && !items.length)) {
    groups.push({ key: path.map((item) => item.id).join("/") || "root", path, lines });
  }
  for (const item of items) {
    if (item.children?.length) groups.push(...groupsOf(item.children, [...path, item]));
  }
  return groups;
}

function GroupHead({ group, from }: { group: Group; from: number }) {
  const path = group.path.slice(from);
  if (!path.length) return null;
  const last = path[path.length - 1]!;
  return (
    <div className="oc-outline-group-head">
      <span className="oc-outline-group-path">
        {path.slice(0, -1).map((item) => (
          <span key={item.id} className="oc-outline-crumb"><RequirementCode>{item.code}</RequirementCode> {item.title}</span>
        ))}
        <span className="oc-outline-crumb" data-last>
          <span className="oc-outline-code"><RequirementCode>{last.code}</RequirementCode></span> {last.title}
        </span>
      </span>
      <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(group.lines.length)}</Text>
    </div>
  );
}

function Groups({ groups, from }: { groups: Group[]; from: number }) {
  return (
    <>
      {groups.map((group) => (
        <section key={group.key} className="oc-outline-group" data-group={group.key}>
          <GroupHead group={group} from={from} />
          <ul className="oc-outline-list">
            {group.lines.map((item) => <OutlineLine key={item.id} item={item} />)}
          </ul>
        </section>
      ))}
    </>
  );
}

/* ── Panes: the sections as a rail, one section's requirements beside it ── */

type Entry = { item: OutlineItem; under?: OutlineItem };

function entriesOf(items: OutlineItem[]): Entry[] {
  const entries: Entry[] = [];
  for (const root of items) {
    const sections = root.children?.filter((child) => child.children?.length) ?? [];
    if (sections.length && sections.length === root.children?.length) {
      for (const child of sections) entries.push({ item: child, under: root });
    } else {
      entries.push({ item: root });
    }
  }
  return entries;
}

function PanesOutline({ items, label, sectionLabel }: { items: OutlineItem[]; label: string; sectionLabel: string }) {
  const entries = useMemo(() => entriesOf(items), [items]);
  const selectedEntry = entries.find((entry) => holdsSelected(entry.item))?.item.id;
  const [picked, setPicked] = useState<string | null>(null);
  useEffect(() => {
    if (selectedEntry) setPicked(selectedEntry);
  }, [selectedEntry]);
  const current = entries.find((entry) => entry.item.id === picked) ?? entries[0];
  if (!current) return null;
  const groups = groupsOf(current.item.children ?? [], [current.item]);
  let lastUnder: OutlineItem | undefined;
  return (
    <div className="oc-outline" data-variant="panes">
      <div className="oc-outline-picker">
        <Selector
          label={sectionLabel}
          isLabelHidden
          value={current.item.id}
          options={entries.map((entry) => ({ value: entry.item.id, label: `${entry.item.code} ${entry.item.title}` }))}
          onChange={(value) => setPicked(value)}
        />
      </div>
      <nav className="oc-outline-rail" aria-label={sectionLabel}>
        <ul>
          {entries.map((entry) => {
            const heading = entry.under && entry.under !== lastUnder ? entry.under : undefined;
            lastUnder = entry.under;
            return (
              <li key={entry.item.id}>
                {heading && <div className="oc-outline-rail-label"><RequirementCode>{heading.code}</RequirementCode> {heading.title}</div>}
                <button
                  type="button"
                  className="oc-outline-rail-item"
                  aria-current={entry.item.id === current.item.id ? "true" : undefined}
                  onClick={() => setPicked(entry.item.id)}
                >
                  <span className="oc-outline-code"><RequirementCode>{entry.item.code}</RequirementCode></span>
                  <span className="oc-outline-title">{entry.item.title}</span>
                  <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(leafCount(entry.item))}</Text>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>
      <div className="oc-outline-pane" role="region" aria-label={label}>
        <div className="oc-outline-pane-title">
          <Text weight="semibold"><RequirementCode>{current.item.code}</RequirementCode> {current.item.title}</Text>
          <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(leafCount(current.item))}</Text>
        </div>
        <Groups groups={groups} from={1} />
      </div>
    </div>
  );
}

/* ── Flat: one list, each group under a heading that stays in view ── */

function FlatOutline({ items, label }: { items: OutlineItem[]; label: string }) {
  const groups = useMemo(() => groupsOf(items), [items]);
  return (
    <div className="oc-outline" data-variant="flat" role="region" aria-label={label}>
      <Groups groups={groups} from={0} />
    </div>
  );
}

/**
 * A framework's requirements under their sections, for the framework preview and the framework page. It replaces
 * the nested tree with guide lines: a section is a heading with its requirement count, a requirement one line with
 * its code in a column of its own, and no level is drawn as a vertical rule.
 */
export function RequirementOutline({ items, variant = "sections", isFiltered = false, sectionLabel = "Section", ...rest }: RequirementOutlineProps) {
  const label = rest["aria-label"];
  if (variant === "panes") return <PanesOutline items={items} label={label} sectionLabel={sectionLabel} />;
  if (variant === "flat") return <FlatOutline items={items} label={label} />;
  return <SectionsOutline items={items} isFiltered={isFiltered} label={label} />;
}
