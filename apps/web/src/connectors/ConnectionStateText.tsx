import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { connectionState } from "./connectionState";
import type { Connector } from "./transport";

/** A connection's state, with the phrase that says which of its four states it is after the status. */
export function ConnectionStateText({ connector }: { connector: Connector }) {
  const { state, detail } = connectionState(connector);
  return <ConnectorHealthText state={state} reason={detail || undefined} />;
}
