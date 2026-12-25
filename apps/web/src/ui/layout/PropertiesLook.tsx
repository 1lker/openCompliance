// PROTOTYPE, not for commit: three looks for a record's properties, picked by localStorage "oc.props".
import { ChevronDown } from "lucide-react";
import { useId, useLayoutEffect, useState, type ReactElement, type ReactNode } from "react";
import { createPortal } from "react-dom";
import "./properties-look.css";

export type Look = "now" | "rows" | "line" | "grid";
export const look: Look = (localStorage.getItem("oc.props") as Look | null) ?? "now";
document.documentElement.dataset.props = look;

export function PropertiesLook({ facts, labels, ariaLabel }: { facts: ReactElement[]; labels: readonly string[]; ariaLabel?: string }) {
  const restCount = facts.filter((fact) => !labels.includes((fact.props as { label: string }).label)).length;
  const all = (look === "grid" && innerWidth >= 640) || (look !== "line" && restCount <= 1);
  const [open, setOpen] = useState(all);
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => {
    const find = () => setSlot(document.getElementById("oc-props-slot"));
    find(); const id = setInterval(find, 200); return () => clearInterval(id);
  }, []);
  const id = useId();
  const of = (fact: ReactElement) => fact.props as { label: string; children?: ReactNode };
  const lead = facts.filter((fact) => labels.includes(of(fact).label));
  const rest = facts.filter((fact) => !labels.includes(of(fact).label));
  const row = (fact: ReactElement) => <div key={fact.key}><dt>{of(fact).label}</dt><dd>{of(fact).children}</dd></div>;
  const toggle = rest.length > 0 && !all && (
    <button type="button" className="oc-props-more" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
      {open ? "Show less" : `${rest.length} more`}<ChevronDown aria-hidden="true" />
    </button>
  );
  const status = <div className="oc-props-status" hidden><dt>Status</dt><dd id="oc-props-status" /></div>;
  const body = look === "line" ? (
    <section className="oc-props" aria-label={ariaLabel}>
      <div className="oc-props-lead"><dl>{status}{lead.map(row)}</dl>{toggle}</div>
      {open && <dl id={id} className="oc-props-rest">{rest.map(row)}</dl>}
    </section>
  ) : (
    <section className="oc-props" aria-label={ariaLabel}>
      <dl id={id}>{status}{lead.map(row)}{open && rest.map(row)}</dl>
      {toggle}
    </section>
  );
  return slot ? createPortal(body, slot) : body;
}
