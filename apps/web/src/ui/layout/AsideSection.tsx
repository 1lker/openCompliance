import { useId, type ReactNode } from "react";
import "./aside-section.css";

/**
 * One of several like parts of a page (a clause of a standard), read across: what it is, how it stands and its facts on
 * the left, the records behind it on one soft surface to the right. Below 1024 px the records stand under
 * the heading and its facts. Only where a page repeats such parts: a single part is a `Region`.
 */
export function AsideSection({ title, state, facts, children }: {
  title: string;
  /** Its status, under the title. */
  state?: ReactNode;
  facts?: ReactNode;
  children: ReactNode;
}) {
  const headingId = useId();
  return (
    <section className="oc-aside-section" aria-labelledby={headingId}>
      <div className="oc-aside-section-head">
        <h2 id={headingId}>{title}</h2>
        {state && <div className="oc-aside-section-state">{state}</div>}
        {facts}
      </div>
      <div className="oc-aside-section-body">{children}</div>
    </section>
  );
}

/** The parts of the page under one another, evenly apart. */
export function AsideSections({ children }: { children: ReactNode }) {
  return <div className="oc-aside-sections">{children}</div>;
}
