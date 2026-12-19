import type { ReactNode } from "react";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../BreakAtSeparators";
import { InlineRow } from "./InlineFacts";
import "./page.css";

/** Let a long account name wrap before its result or action. The facts use the full row below it. */
export function RosterIdentity({ name, end, children }: {
  name: string;
  end?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="oc-roster-identity">
      <InlineRow wrap="nowrap" fill={end ? "start" : undefined}>
        <Text weight="medium"><BreakAtSeparators value={name} /></Text>
        {end && <div className="oc-roster-end">{end}</div>}
      </InlineRow>
      {children}
    </div>
  );
}
