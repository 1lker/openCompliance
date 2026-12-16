import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useId, type ReactNode } from "react";
import "../ui.css";

/**
 * Home's two columns (DESIGN.md pattern 4). From 1024 px the work takes the start column, two parts wide, and the
 * program's facts sit beside it, one part wide, with no frame. `lead` is the one fact a phone states before the work
 * (the next audit): from 1024 px it heads the facts column. Below 1024 px all is one column: the lead, the work, then
 * the facts. The facts column is a region whose heading (`asideTitle`) is read, not drawn. When the work has nothing
 * to show, the facts take the whole width.
 */
export function HomeColumns({ lead, main, aside, asideTitle, asideHeadingId }: {
  lead?: ReactNode;
  main: ReactNode;
  aside: ReactNode;
  asideTitle: string;
  /** A stable ID for the facts column's heading, for links to it by fragment. */
  asideHeadingId?: string;
}) {
  const generatedId = useId();
  const id = asideHeadingId ?? generatedId;
  return (
    <div className="oc-home-columns" data-has-lead={lead ? "true" : undefined}>
      {lead && <div className="oc-home-lead">{lead}</div>}
      <div className="oc-home-main">{main}</div>
      <section className="oc-home-aside" aria-labelledby={id}>
        <VisuallyHidden as="h2" id={id}>{asideTitle}</VisuallyHidden>
        {aside}
      </section>
    </div>
  );
}

/**
 * One block of Home's facts column, with no frame: a muted heading at the supporting size, an optional muted fact
 * beside it, then its content. `level` 2 for a block that stands on its own (the lead), 3 inside the facts column.
 */
export function AsideSection({ title, level = 3, meta, children }: {
  title: string;
  level?: 2 | 3;
  meta?: ReactNode;
  children?: ReactNode;
}) {
  const id = useId();
  return (
    <section className="oc-aside-section" aria-labelledby={id}>
      <div className="oc-aside-section-head">
        <Text as={level === 2 ? "h2" : "h3"} id={id} type="supporting" weight="medium" color="secondary" display="block">
          {title}
        </Text>
        {meta && <Text type="supporting" color="secondary" hasTabularNumbers>{meta}</Text>}
      </div>
      {children}
    </section>
  );
}

export type BarSegment = { id: string; tone: "error" | "warning" | "success" | "neutral"; value: number };

/**
 * One total as a bar of its parts, each part in the muted fill of its state's badge, so a state has one colour on the
 * page. A part above zero keeps a width the eye can find. The words beside the bar always carry the counts; `label`
 * says them to assistive technology.
 */
export function SegmentBar({ label, segments }: { label: string; segments: readonly BarSegment[] }) {
  const shown = segments.filter((segment) => segment.value > 0);
  const total = shown.reduce((sum, segment) => sum + segment.value, 0);
  const gap = 0.6;
  const room = 100 - gap * Math.max(0, shown.length - 1);
  const widths = shown.map((segment) => Math.max(2, (segment.value / Math.max(total, 1)) * room));
  const scale = room / Math.max(widths.reduce((sum, width) => sum + width, 0), 1);
  let x = 0;
  return (
    <span className="oc-segment-bar" role="img" aria-label={label}>
      <svg viewBox="0 0 100 1" preserveAspectRatio="none" aria-hidden="true" focusable="false">
        {shown.map((segment, index) => {
          const width = widths[index]! * scale;
          const rect = <rect key={segment.id} x={x} y={0} width={width} height={1} data-tone={segment.tone} />;
          x += width + gap;
          return rect;
        })}
      </svg>
    </span>
  );
}
