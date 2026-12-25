import { PermissionLabel } from "../ui/layout/ConnectorHelp";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Identifier } from "../ui/Identifier";
import { Facts, FoldedRows, Region, Rows, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CoverageText } from "../ui/status/CoverageText";
import type { NotObservedRead, UnreadPermission } from "./notObserved";
import type { EntraCredentialSource, EntraPermission } from "./transport";

const credentialLabels: Record<EntraCredentialSource, string> = {
  get client_secret() { return connectorText("providers.common.clientSecretFile"); },
  get client_certificate() { return connectorText("providers.common.clientCertificateFile"); },
};

function NotObservedState({ state }: { state: NotObservedRead["state"] }) {
  const { t } = useTranslation("evidence-connectors");
  return state === "refused"
    ? <CoverageText coverage="not_collected" detail={t("providers.entra.microsoftRefusedTheReadThePermissionOrThe")} />
    : <CoverageText coverage="partly_collected" detail={t("providers.entra.microsoftGraphDidNotAnswerInFull")} />;
}

/**
 * Every application permission the test reads with, the fact it unlocks and the licence that fact needs.
 * A read the latest run did not observe is marked on its own row. A connected page folds the list (`isFolded`); the
 * `unread` permissions stay in view.
 */
export default function EntraPermissions({ permissions, description, unread = [], isFolded = false, isLoading = false, clientId, credentialSource }: {
  permissions: EntraPermission[];
  description: string;
  unread?: UnreadPermission[];
  isFolded?: boolean;
  /** The tests, which say what must stay in view, are still loading: a placeholder stands for the list. */
  isLoading?: boolean;
  clientId?: string | null;
  credentialSource?: EntraCredentialSource | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const hasAppFacts = Boolean(clientId || credentialSource);
  const readOf = (item: EntraPermission) => unread.find((read) => read.permission === item.permission);
  const inView = permissions.filter((item) => readOf(item));
  const rest = permissions.filter((item) => !readOf(item));

  const restLabel = t(inView.length > 0 ? "providers.entra.otherPermissionsAndLicences" : "providers.entra.permissionsAndLicences");

  function permissionRow(item: EntraPermission) {
    const read = readOf(item);
    const licence = <Text type="supporting" color="secondary">{item.licence ?? t("providers.entra.noLicenceNeeded")}</Text>;
    return (
      <ListItem
        key={item.permission}
        label={<PermissionLabel name={item.permission} purpose={item.unlocks}><Code size="inherit"><BreakAtSeparators value={item.permission} /></Code></PermissionLabel>}
        description={(
          <TightStack>
            {read?.state && <NotObservedState state={read.state} />}
            {narrow && licence}
          </TightStack>
        )}
        endContent={narrow ? undefined : licence}
      />
    );
  }

  return (
    <Region
      title={t("providers.common.access")}
      meta={t("providers.common.permissionsCount", { count: permissions.length, amount: connectorCount(permissions.length) })}
      description={description}
    >
      {hasAppFacts && (
        <Facts placement="page">
          {clientId && (
            <MetadataListItem label={t("providers.common.application")}>
              <Identifier value={clientId} label={t("providers.common.applicationClientID")} />
            </MetadataListItem>
          )}
          {credentialSource && (
            <MetadataListItem label={t("providers.common.signsInWith")}>{credentialLabels[credentialSource]}</MetadataListItem>
          )}
        </Facts>
      )}
      {isLoading ? (
        <RegionSkeleton rows={1} label={t("providers.entra.microsoftEntraIDPermissions")} />
      ) : isFolded ? (
        <>
          {inView.length > 0 && <Rows aria-label={t("providers.entra.microsoftEntraIDPermissions")}>{inView.map(permissionRow)}</Rows>}
          {rest.length > 0 && (
            <FoldedRows label={restLabel}>
              <Rows aria-label={restLabel}>{rest.map(permissionRow)}</Rows>
            </FoldedRows>
          )}
        </>
      ) : (
        <Rows aria-label={t("providers.entra.microsoftEntraIDPermissions")}>{permissions.map(permissionRow)}</Rows>
      )}
    </Region>
  );
}
