import { Button } from "@astryxdesign/core/Button";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { ChevronDown, ChevronUp, ChevronsDownUp, ChevronsUpDown, Maximize, Minus, Plus } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { formatCount } from "../format";
import { Person, personName, type PersonRecord } from "../Person";
import "./reporting-tree.css";

type Entry = PersonRecord & { department: string | null };
type Props<T extends Entry> = {
  filters: ReactNode;
  leaders: T[];
  reports: Map<string, T[]>;
  unassigned: T[];
  href: (person: T) => string;
  menu: (person: T) => ReactNode;
  roleLabel: (person: T) => string;
  search: string;
  selected?: string;
  matchCount: number;
  matchIndex: number;
  onNext: () => void;
};

/** Scrollable canvas with native touch and keyboard scrolling. Zoom changes actual layout
 * bounds so the first and last columns remain reachable, even when the tree is very wide. */
function useCanvas(visible: boolean) {
  const canvas = useRef<HTMLDivElement>(null);
  const tree = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number } | null>(null);
  const [zoom, setZoom] = useState(1);
  const fit = useCallback((minimum = 0) => {
    const box = canvas.current;
    const graph = tree.current;
    if (!box || !graph) return;
    // Phones use the page's vertical scroll and fit one column across.
    const fitted = Math.min(1, box.clientWidth / graph.offsetWidth, box.clientHeight / graph.offsetHeight);
    setZoom(box.clientWidth < 640 ? 1 : Math.max(minimum, fitted));
    box.scrollTo(0, 0);
  }, []);
  useEffect(() => {
    if (!visible || !canvas.current) return;
    let width = 0;
    const observer = new ResizeObserver(([entry]) => {
      // The border box keeps its width when a zoom adds or removes a scrollbar, so only a
      // real resize fits the tree again and the reader's own zoom stays.
      const next = entry?.borderBoxSize[0]?.inlineSize;
      if (next === undefined || next === width) return;
      width = next;
      // Keep names readable on entry. Only explicit Fit may shrink a large tree further.
      fit(0.75);
    });
    observer.observe(canvas.current);
    return () => observer.disconnect();
  }, [fit, visible]);
  return { canvas, tree, drag, zoom, setZoom, fit };
}

export function ReportingTree<T extends Entry>({
  filters, leaders, reports, unassigned, href, menu, roleLabel, selected, search, matchCount, matchIndex, onNext,
}: Props<T>) {
  const { t } = useTranslation("people");
  const { canvas, tree, drag, zoom, setZoom, fit } = useCanvas(leaders.length > 0);
  const [closed, setClosed] = useState<Set<string>>(() => new Set());
  const active = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!selected) return;
    setClosed(new Set());
    setZoom(value => Math.max(value, 1));
    // Bring a new match into view once its branch is open. Folding or zooming afterwards
    // leaves the view where the reader put it.
    const frame = requestAnimationFrame(() => active.current?.scrollIntoView({ block: "nearest", inline: "center" }));
    return () => cancelAnimationFrame(frame);
  }, [selected, search, setZoom]);

  function toggle(id: string) {
    const next = new Set(closed);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setClosed(next);
  }

  function branch(person: T, level: number): ReactNode {
    const children = reports.get(person.id);
    const folded = closed.has(person.id);
    const highlighted = person.id === selected;
    const count = children?.length ?? 0;
    const name = personName(person);
    const label = t(folded ? "orgChart.show" : "orgChart.hide", { name });
    return (
      <div className="org-branch" key={person.id} data-level={level}>
        <div className="org-card" data-match={highlighted} ref={highlighted ? active : undefined}>
          <div className="org-menu">{menu(person)}</div>
          <Link href={href(person)} label={name} color="inherit">
            <Person person={person} inline hideAvatar />
          </Link>
          <div className="org-role">{roleLabel(person)}</div>
          <div className="org-department" data-empty={person.department === null}><bdi>{person.department ?? t("orgChart.noDepartment")}</bdi></div>
          {children && (
            <button type="button" className="org-fold" aria-expanded={!folded} onClick={() => toggle(person.id)}
              title={label} aria-label={`${label}, ${t("orgChart.reports", { count, value: formatCount(count) })}`}>
              {folded ? <ChevronDown /> : <ChevronUp />}{formatCount(count)}
            </button>
          )}
        </div>
        {children && !folded && (
          <div className="org-children" role="group" aria-label={name}>
            {children.map(child => branch(child, level + 1))}
          </div>
        )}
      </div>
    );
  }

  const expand = closed.size > 0;
  const toggleLabel = t(expand ? "orgChart.expand" : "orgChart.collapse");
  return (
    <div className="org-chart">
      <div className="org-controls">
        <div className="org-filters">{filters}</div>
        {search && <span role="status">{matchCount
          ? t("orgChart.match", { index: formatCount(matchIndex + 1), total: formatCount(matchCount) })
          : t("orgChart.noPeopleMatchYourSearch")}</span>}
        {matchCount > 1 && <Button variant="secondary" label={t("orgChart.next")} onClick={onNext} />}
        {!!leaders.length && (
          <div className="org-zoom">
            <IconButton variant="ghost" icon={expand ? <ChevronsUpDown /> : <ChevronsDownUp />} label={toggleLabel} tooltip={toggleLabel}
              onClick={() => setClosed(new Set(expand ? [] : reports.keys()))} />
            <IconButton variant="ghost" icon={<Minus />} label={t("orgChart.zoomOut")} tooltip={t("orgChart.zoomOut")}
              onClick={() => setZoom(Math.max(zoom * 0.8, 0.1))} isDisabled={zoom <= 0.1} />
            <output>{t("orgChart.zoom", { value: formatCount(Math.round(zoom * 100)) })}</output>
            <IconButton variant="ghost" icon={<Plus />} label={t("orgChart.zoomIn")} tooltip={t("orgChart.zoomIn")}
              onClick={() => setZoom(Math.min(zoom * 1.25, 3))} isDisabled={zoom >= 3} />
            <IconButton variant="ghost" icon={<Maximize />} label={t("orgChart.fit")} tooltip={t("orgChart.fit")} onClick={() => fit()} />
          </div>
        )}
      </div>
      {leaders.length ? (
        <div className="org-canvas" ref={canvas} tabIndex={0} role="region" aria-label={t("peopleView.organisationChart")}
          onPointerDown={event => {
            if (event.pointerType !== "mouse" || event.button !== 0 || (event.target as Element).closest("button,a")) return;
            const box = event.currentTarget;
            box.setPointerCapture(event.pointerId);
            drag.current = { x: event.clientX + box.scrollLeft, y: event.clientY + box.scrollTop };
          }}
          onPointerMove={event => {
            if (drag.current) event.currentTarget.scrollTo(drag.current.x - event.clientX, drag.current.y - event.clientY);
          }}
          onLostPointerCapture={() => { drag.current = null; }}>
          <div className="org-tree" ref={tree} style={{ zoom }}>{leaders.map(person => branch(person, 0))}</div>
        </div>
      ) : <p>{t("orgChart.start")}</p>}
      {unassigned.length > 0 && (
        <section className="org-unassigned" aria-label={t("orgChart.unassigned")}>
          <div>
            <strong>{t("orgChart.unassigned")}</strong>{" "}
            <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(unassigned.length)}</Text>
          </div>
          {unassigned.map(person => branch(person, -1))}
        </section>
      )}
    </div>
  );
}
