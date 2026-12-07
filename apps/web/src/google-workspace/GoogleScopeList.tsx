import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Rows } from "../ui/layout";
import { GOOGLE_SCOPE_NAMES } from "./transport";

/** The scope URL, wrapping between its parts. */
function ScopeUrl({ scope }: { scope: string }) {
  return (
    <Code size="inherit">
      <BreakAtSeparators value={scope} />
    </Code>
  );
}

/** Read-only Google scopes by what they let collection read, with the scope itself as secondary text. */
export default function GoogleScopeList({ scopes }: { scopes: readonly string[] }) {
  return (
    <Rows kind="log">
      {scopes.map((scope) => (
        <ListItem key={scope} label={GOOGLE_SCOPE_NAMES[scope] ?? "Read-only access"} description={<ScopeUrl scope={scope} />} />
      ))}
    </Rows>
  );
}
