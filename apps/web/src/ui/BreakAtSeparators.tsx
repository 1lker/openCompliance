import { Fragment } from "react";
import "./ui.css";

/** After each of these a long value may wrap: path, domain, email, name and ID separators. */
const SEPARATORS = /(?<=[/.:@_-])/;

/** Same separator points plus camelCase word boundaries for machine tokens like `microsoftAuthenticatorPush`. */
const CAMEL_AND_SEPARATORS = /(?<=[/.:@_-])|(?<=[a-z0-9])(?=[A-Z])/;

/**
 * A long machine value with a line-break opportunity after each separator, so it wraps between
 * its parts ("admin.directory." / "user.readonly", "marcus.chen@" / "northwind.example") and never
 * inside a word. Pair it with the `oc-break-at-separators` class on the element that holds it.
 */
export function BreakAtSeparators({ value, atCamelCase = false }: { value: string; atCamelCase?: boolean }) {
  const pattern = atCamelCase ? CAMEL_AND_SEPARATORS : SEPARATORS;
  return (
    <span className="oc-break-at-separators">
      {value.split(pattern).map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </span>
  );
}
