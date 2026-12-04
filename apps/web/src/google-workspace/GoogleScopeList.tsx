import { Code } from "@astryxdesign/core/Code";
import { List, ListItem } from "@astryxdesign/core/List";
import { Fragment } from "react";
import { GOOGLE_SCOPE_NAMES } from "./transport";

/** The scope URL with a break opportunity after each slash and dot, so it wraps between its parts. */
function ScopeUrl({ scope }: { scope: string }) {
  const parts = scope.split(/(?<=[/.])/);
  return (
    <Code size="inherit" className="gws-scope-url">
      {parts.map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </Code>
  );
}

/** Read-only Google scopes by what they let collection read, with the scope itself as secondary text. */
export default function GoogleScopeList({ scopes }: { scopes: readonly string[] }) {
  return (
    <List density="compact" edge="flush">
      {scopes.map((scope) => (
        <ListItem key={scope} label={GOOGLE_SCOPE_NAMES[scope] ?? "Read-only access"} description={<ScopeUrl scope={scope} />} />
      ))}
    </List>
  );
}
