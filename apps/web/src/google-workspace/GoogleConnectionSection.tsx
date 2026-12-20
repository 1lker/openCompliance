import { useTranslation } from "react-i18next";
import { connectorCount } from "../connectors/connectorText";
import { Code } from "@astryxdesign/core/Code";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Facts, InlineRow, Region, Rows, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { GOOGLE_SCOPE_NAMES } from "./transport";
import type { GoogleWorkspaceStatus } from "./types";

/** The scope URL, wrapping between its parts. */
function ScopeUrl({ scope }: { scope: string }) {
  return (
    <Code size="inherit">
      <BreakAtSeparators value={scope} />
    </Code>
  );
}

/** Stored consent and the read-only scopes Google Workspace uses (DESIGN.md pattern 18 Access section). */
export default function GoogleConnectionSection({
  status,
  access,
  showScheduledNotSetUp = false,
}: {
  status: GoogleWorkspaceStatus;
  access: WorkspaceAccess;
  showScheduledNotSetUp?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const { grant } = status;
  const unattended = status.unattended === "available";
  const grantedSet = new Set(grant?.grantedScopes ?? []);
  const missingSet = new Set(status.missingScopes);
  const scopes = [...new Set([...status.requestedScopes, ...(grant?.grantedScopes ?? []), ...status.missingScopes])];

  const description = unattended
    ? t("providers.googleWorkspace.openComplianceKeepsAnEncryptedRefreshTokenFrom")
    : t("providers.googleWorkspace.eachCollectionNeedsAnOperatorToApproveRead");
  const rows = scopes.length > 0 && (
    <Rows aria-label={t("providers.googleWorkspace.googleWorkspacePermissions")}>
      {scopes.map((scope) => {
        const state = !grant
          ? "unchecked"
          : missingSet.has(scope)
            ? "missing"
            : grantedSet.has(scope)
              ? "granted"
              : "missing";
        const mark = <LifecycleText kind="connector_scope" state={state} />;
        const label = GOOGLE_SCOPE_NAMES[scope] ?? t("providers.googleWorkspace.readOnlyAccess");
        return (
          <ListItem
            key={scope}
            align="first-line"
            label={narrow ? <InlineRow justify="between"><Text weight="medium">{label}</Text>{mark}</InlineRow> : label}
            description={<TightStack><ScopeUrl scope={scope} /></TightStack>}
            endContent={narrow ? undefined : mark}
          />
        );
      })}
    </Rows>
  );
  // Keep the permission list available under its existing disclosure when every scope was granted.
  const allGranted = grant !== null && scopes.length > 0 && scopes.every((scope) => grantedSet.has(scope) && !missingSet.has(scope));

  return (
    <Region
      title={t("providers.common.access")}
      description={description}
    >
      <Facts placement="stack">
        <MetadataListItem label={t("providers.googleWorkspace.storedAccess")}>
          {grant ? (
            <Person
              person={grant.consentedBy}
              secondary={<>{t("providers.googleWorkspace.consented")} <DateText value={grant.consentedAt} withTime /></>}
            />
          ) : (
            <Text as="span">{t("providers.googleWorkspace.noTokenStored")}</Text>
          )}
        </MetadataListItem>
      </Facts>
      {showScheduledNotSetUp && (
        <NotSetUp
          capability={t("providers.googleWorkspace.scheduledCollection")}
          consequence={t("providers.googleWorkspace.scheduledCollectionsWithoutABrowserCannotRunYet")}
          access={access}
          inSetupCheck={false}
        />
      )}
      {allGranted ? (
        <Collapsible
          defaultIsOpen={false}
          trigger={(
            <Text as="span" type="label" weight="semibold">
              {t("providers.googleWorkspace.allPermissionsGranted", { count: scopes.length, amount: connectorCount(scopes.length) })}
            </Text>
          )}
        >
          {rows}
        </Collapsible>
      ) : rows}
    </Region>
  );
}
