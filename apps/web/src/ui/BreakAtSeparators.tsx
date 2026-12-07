import { Fragment } from "react";
import "./ui.css";

/** After each of these a long value may wrap: path, domain, email and name separators. */
const SEPARATORS = /(?<=[/.@_-])/;

/**
 * A long machine value with a line-break opportunity after each separator, so it wraps between
 * its parts ("admin.directory." / "user.readonly", "marcus.chen@" / "northwind.example") and never
 * inside a word. Pair it with the `oc-break-at-separators` class on the element that holds it.
 */
export function BreakAtSeparators({ value }: { value: string }) {
  return (
    <span className="oc-break-at-separators">
      {value.split(SEPARATORS).map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </span>
  );
}
