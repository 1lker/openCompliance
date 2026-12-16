import { useTranslation } from "react-i18next";
import { connectorText } from "./connectorText";
import { Banner } from "@astryxdesign/core/Banner";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { views } from "../workspace-nav";
import { providerDisplay } from "./providerDisplay";
import type { Connector } from "./transport";
import { MachineText } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";

const refusalKeys = new Map([
  ["connector_disconnected", "connectors.thisConnectorIsDisconnectedReconnectItOn"],
  ["connector_repository_not_selected", "connectors.repositoryNotSelected"],
  ["repository_required", "connectors.moreThanOneRepositoryIsSelectedChoose"],
  ["repository_not_accessible", "connectors.githubNoLongerListsThisRepositoryVerify"],
  ["invalid_scope_entry", "connectors.theProgramScopeEntryIsNotIn"],
]);
export const collectionRefusals = {
  has: (code: string) => refusalKeys.has(code),
  get(code: string) {
    const key = refusalKeys.get(code);
    return key ? connectorText(key) : undefined;
  },
};

/** Why a connector refuses a new collection, from the inventory. */
export function collectionBlock(connector: Connector | undefined): "disconnected" | "not_selected" | undefined {
  if (connector?.collection === "disconnected") return "disconnected";
  if (connector?.collectedResource?.selected === false) return "not_selected";
  return undefined;
}

export function DisconnectedBy({ connector }: { connector: Connector }) {
  const { t } = useTranslation("evidence-connectors");
  if (!connector.disconnected) return null;
  return (
    <>{t("connectors.by")} <bdi>{personInSentence(connector.disconnected.by)}</bdi>, <DateText value={connector.disconnected.at} withTime /></>
  );
}

/** Tells an operator on a collection screen why its collection controls are off. */
export function CollectionNotice({ connector }: { connector: Connector }) {
  const { t } = useTranslation("evidence-connectors");
  const block = collectionBlock(connector);
  if (!block) return null;
  const label = providerDisplay[connector.provider].label;
  const connectorsLink = <TextLink href={views.connectors.href} type="supporting" color="inherit">{t("connectors.openConnectors")}</TextLink>;
  if (block === "disconnected") {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("connectors.isDisconnected", { name: label })}
        description={(
          <>
            {connector.disconnected && <><DisconnectedBy connector={connector} />. </>}
            {t("connectors.noRunStartsUntilAnOperatorReconnects")} {connectorsLink}
          </>
        )}
      />
    );
  }
  return (
    <Banner
      status="warning"
      role="status"
      title={t("connectors.configuredNotSelected")}
      description={(
        <>
          <MachineText as="span">{connector.collectedResource?.resource}</MachineText> {t("connectors.leftOut")} {connectorsLink}
        </>
      )}
    />
  );
}
