import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import { connectionState, lastRunIncomplete } from "./connectionState";
import { connectorText } from "./connectorText";
import type { Connector } from "./transport";

/**
 * A connection's state, with the phrase that says which of its four states it is after the status. A working
 * connection whose last run read only part of its source shows that alone, as the Connectors list does: "Connected"
 * beside "Last run incomplete" reads as a contradiction.
 */
export function ConnectionStateText({ connector }: { connector: Connector }) {
  if (lastRunIncomplete(connector)) return <StatusMark form="attention" label={connectorText("connectors.lastRunIncomplete")} />;
  const { state, detail } = connectionState(connector);
  return <ConnectorHealthText state={state} reason={detail || undefined} />;
}
