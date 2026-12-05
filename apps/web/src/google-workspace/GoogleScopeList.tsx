import { Code } from "@astryxdesign/core/Code";
import { List, ListItem } from "@astryxdesign/core/List";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { GOOGLE_SCOPE_NAMES } from "./transport";

/** The scope URL, wrapping between its parts. */
function ScopeUrl({ scope }: { scope: string }) {
  return (
    <Code size="inherit" className="oc-break-at-separators">
      <BreakAtSeparators value={scope} />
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
