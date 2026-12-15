import { Banner } from "@astryxdesign/core/Banner";
import { Link } from "@astryxdesign/core/Link";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { views } from "../workspace-nav";
import { providerDisplay } from "./providerDisplay";
import type { Connector } from "./transport";
import { MachineText } from "../ui/layout";

export const collectionRefusals = new Map([
  ["connector_disconnected", "This connector is disconnected. Reconnect it on Connectors to collect."],
  ["connector_repository_not_selected", "This repository is not selected for collection. Select it under Repositories, or on Connectors."],
  ["repository_required", "More than one repository is selected. Choose which one to use."],
  ["repository_not_accessible", "GitHub no longer lists this repository. Verify repositories again, or choose another."],
  ["invalid_scope_entry", "The Program scope entry is not in scope today. Choose another entry."],
]);

/** Why a connector refuses a new collection, from the inventory. */
export function collectionBlock(connector: Connector | undefined): "disconnected" | "not_selected" | undefined {
  if (connector?.collection === "disconnected") return "disconnected";
  if (connector?.collectedResource?.selected === false) return "not_selected";
  return undefined;
}

export function DisconnectedBy({ connector }: { connector: Connector }) {
  if (!connector.disconnected) return null;
  return (
    <>By <bdi>{personInSentence(connector.disconnected.by)}</bdi>, <DateText value={connector.disconnected.at} withTime /></>
  );
}

/** Tells an operator on a collection screen why its collection controls are off. */
export function CollectionNotice({ connector }: { connector: Connector }) {
  const block = collectionBlock(connector);
  if (!block) return null;
  const label = providerDisplay[connector.provider].label;
  const connectorsLink = <Link href={views.connectors.href} type="supporting" color="inherit" hasUnderline>Open Connectors</Link>;
  if (block === "disconnected") {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${label} is disconnected`}
        description={(
          <>
            {connector.disconnected && <><DisconnectedBy connector={connector} />. </>}
            No run starts until an operator reconnects it. {connectorsLink}
          </>
        )}
      />
    );
  }
  return (
    <Banner
      status="warning"
      role="status"
      title="The configured repository is not selected"
      description={(
        <>
          <MachineText as="span">{connector.collectedResource?.resource}</MachineText> is left out of the
          selection on Connectors. No run is scheduled and manual collection is refused. {connectorsLink}
        </>
      )}
    />
  );
}
