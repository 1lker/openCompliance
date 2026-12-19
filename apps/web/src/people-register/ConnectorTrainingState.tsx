import { translate } from "../i18n/people";
import { StatusMark } from "../ui/status/StatusMark";
import type { ConnectorTraining } from "./transport";

/** How a training tool's record stands, in the shared status forms. */
export function ConnectorTrainingState({ record }: { record: ConnectorTraining }) {
  const label = translate(`peopleList.connectorTraining.${record.status}`);
  switch (record.status) {
    case "completed": return <StatusMark form="done" label={label} />;
    case "past_due": return <StatusMark form="attention" label={label} />;
    case "incomplete": return <StatusMark form="progress" label={label} />;
    default: return <StatusMark form="badge" tone="neutral" label={label} />;
  }
}
