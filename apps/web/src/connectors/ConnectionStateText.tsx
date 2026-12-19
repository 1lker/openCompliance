import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { connectionState } from "./connectionState";
import type { Connector } from "./transport";

/** List rows keep supplementary detail in their own column. */
export function ConnectionStateText({ connector, inRow = false }: { connector: Connector; inRow?: boolean }) {
  const { state, cause, detail } = connectionState(connector);
  return (
    <ConnectorHealthText
      state={state}
      cause={cause}
      size={inRow ? "supporting" : undefined}
      appearance={inRow ? "plain" : undefined}
      reason={inRow ? undefined : detail}
    />
  );
}
