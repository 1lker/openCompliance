import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type ReactNode } from "react";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, Facts, Region, RegisterTable, Rows, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { EntraAccountIdentity, HELD_LABELS, SCOPE_LABELS } from "./EntraAccountIdentity";
import type {
  EntraAccount,
  EntraCapability,
  EntraEnforcement,
  EntraEnforcementSource,
  EntraHolderKind,
  EntraRoleHolder,
  EntraRoleHolding,
} from "./transport";

const capabilityLabels: Record<EntraCapability, string> = {
  get capable() { return connectorText("providers.entra.capable"); },
  get registered_not_capable() { return connectorText("providers.entra.registeredNotCapable"); },
  get not_registered() { return connectorText("providers.entra.notRegistered"); },
  get not_read() { return connectorText("providers.entra.notObserved"); },
};

const enforcementLabels: Record<EntraEnforcement, string> = {
  get enforced() { return connectorText("providers.entra.enforced"); },
  get not_enforced() { return connectorText("providers.entra.notEnforced"); },
  get not_determined() { return connectorText("providers.entra.notDetermined"); },
};

const enforcementSourceLabels: Record<EntraEnforcementSource, string> = {
  get security_defaults() { return connectorText("providers.entra.securityDefaults"); },
  get conditional_access() { return connectorText("providers.entra.conditionalAccess"); },
};

const holderKindLabels: Record<EntraHolderKind, string> = {
  get guest() { return connectorText("providers.entra.guestAccount"); },
  get service_principal() { return connectorText("providers.entra.servicePrincipal"); },
  get not_selected() { return connectorText("providers.entra.accountNotSelected"); },
  get excluded() { return connectorText("providers.entra.excludedFromRoster"); },
};

const exclusionLabels: Record<NonNullable<EntraAccount["excluded"]>, string> = {
  get disabled() { return connectorText("providers.entra.excludedDisabled"); },
  get no_role() { return connectorText("providers.entra.excludedHoldsNoRole"); },
};

/** A fact's own read time, so a reader sees how old each one is. */
function ObservedAt({ value }: { value: string }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return <Text type="supporting" color="secondary">{tProvider("providers.entra.read2")} <DateText value={value} withTime /></Text>;
}

function Roles({ roles, empty }: { roles: EntraRoleHolding[]; empty: string }) {
  if (roles.length === 0) return <Text color="secondary">{empty}</Text>;
  return (
    <Rows kind="log">
      {roles.map((holding) => (
        <ListItem
          key={`${holding.role}:${holding.held}:${holding.scope}`}
          label={<bdi>{holding.role}</bdi>}
          description={(
            <Text type="supporting" color="secondary">
              {HELD_LABELS[holding.held]}
              {holding.scope !== "tenant" && <> · {SCOPE_LABELS[holding.scope]}</>}
            </Text>
          )}
        />
      ))}
    </Rows>
  );
}

function RolesCell({ account }: { account: EntraAccount }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <TightStack>
      <Roles roles={account.roles} empty={account.excluded === "no_role" ? tProvider("providers.entra.holdsNoRole") : tProvider("providers.entra.noRoleObserved")} />
      <ObservedAt value={account.rolesObservedAt} />
    </TightStack>
  );
}

const registeredLabel = (registered: boolean | null) =>
  registered === null ? connectorText("providers.entra.notObserved") : registered ? connectorText("providers.entra.registered") : connectorText("providers.entra.notRegistered");

/** Microsoft Graph names authentication methods in camelCase (`microsoftAuthenticatorPush`); allow wrapping between words. */
function MethodList({ methods }: { methods: readonly string[] }) {
  return (
    <bdi>
      {methods.map((method, index) => (
        <Fragment key={`${method}-${index}`}>
          {index > 0 && ", "}
          <BreakAtSeparators value={method} atCamelCase />
        </Fragment>
      ))}
    </bdi>
  );
}

/**
 * MFA capable decides the outcome. In the table, MFA registered, which is weaker, is the line under it,
 * with the methods Microsoft lists, so the six facts of an account fit five columns. Where capability
 * already says it (not registered, or not observed) and no method is listed, the line is left out.
 */
function CapabilityCell({ account, withRegistration = false }: { account: EntraAccount; withRegistration?: boolean }) {
  const { capability, registered, methods } = account;
  const saidByCapability = methods.length === 0
    && ((capability === "not_registered" && registered === false) || (capability === "not_read" && registered === null));
  return (
    <TightStack>
      <Text>{capabilityLabels[capability]}</Text>
      {withRegistration && !saidByCapability && (
        <Text type="supporting" color="secondary">
          {registeredLabel(registered)}
          {methods.length > 0 && <> · <MethodList methods={methods} /></>}
        </Text>
      )}
      <ObservedAt value={account.registrationObservedAt} />
    </TightStack>
  );
}

/** MFA registered is weaker than MFA capable and is its own fact: the state, then the methods Microsoft lists. */
function RegisteredCell({ account }: { account: EntraAccount }) {
  const { registered, methods } = account;
  return (
    <TightStack>
      <Text>{registeredLabel(registered)}</Text>
      {methods.length > 0 && <Text type="supporting" color="secondary"><MethodList methods={methods} /></Text>}
    </TightStack>
  );
}

function EnforcementCell({ account }: { account: EntraAccount }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { enforcement, enforcedBy, policies } = account;
  return (
    <TightStack>
      <Text>{enforcementLabels[enforcement]}</Text>
      {enforcement === "not_determined" && (
        <Text type="supporting" color="secondary">
          {policies.length > 0
            ? <>{tProvider("providers.entra.conditionalAccessLeavesItOpen")} <bdi>{policies.join(", ")}</bdi></>
            : tProvider("providers.entra.policyConditionsOrUnreadDataLeaveItOpen")}
        </Text>
      )}
      {enforcement === "enforced" && enforcedBy && (
        <Text type="supporting" color="secondary">
          {enforcementSourceLabels[enforcedBy]}
          {policies.length > 0 && <>: <bdi>{policies.join(", ")}</bdi></>}
        </Text>
      )}
      <ObservedAt value={account.enforcementObservedAt} />
    </TightStack>
  );
}

function OutcomeCell({ account }: { account: EntraAccount }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (account.outcome === "excluded") {
    return (
      <TightStack>
        <Text>{account.excluded ? exclusionLabels[account.excluded] : tProvider("providers.common.excluded22")}</Text>
        {account.excluded === "disabled" && <ObservedAt value={account.accountObservedAt} />}
      </TightStack>
    );
  }
  return <CheckResultBadge result={account.outcome} />;
}

function AccountsTable({ accounts }: { accounts: EntraAccount[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const person = (account: EntraAccount) => (
    <EntraAccountIdentity
      objectId={account.objectId}
      displayName={account.displayName}
      userPrincipalName={account.userPrincipalName}
    />
  );
  const narrowColumns: TableColumn<EntraAccount>[] = [{
    key: "account",
    header: tProvider("providers.common.account"),
    width: proportional(1),
    renderCell: (account) => (
      // On a phone each fact is a "label value" pair beside its label, as a peek draws them, so an account takes about
      // half the height of labels over values and every fact keeps the time it was read.
      <ContentStack>
        {person(account)}
        <Facts
          placement="peek"
          items={[
            { label: tProvider("providers.entra.roles"), value: <RolesCell account={account} /> },
            { label: tProvider("providers.entra.mfaCapable"), value: <CapabilityCell account={account} /> },
            { label: tProvider("providers.entra.mfaRegistered"), value: <RegisteredCell account={account} /> },
            { label: tProvider("providers.entra.enforcement"), value: <EnforcementCell account={account} /> },
            { label: tProvider("providers.common.outcome"), value: <OutcomeCell account={account} /> },
          ]}
        />
      </ContentStack>
    ),
  }];
  const columns: TableColumn<EntraAccount>[] = [
    { key: "account", header: tProvider("providers.common.account"), width: proportional(2, { minWidth: 0 }), renderCell: person },
    { key: "roles", header: tProvider("providers.entra.roles"), width: proportional(1.4, { minWidth: 0 }), renderCell: (account) => <RolesCell account={account} /> },
    {
      key: "capable",
      header: tProvider("providers.entra.mfaCapable"),
      width: proportional(1.3, { minWidth: 0 }),
      renderCell: (account) => <CapabilityCell account={account} withRegistration />,
    },
    { key: "enforcement", header: tProvider("providers.entra.enforcement"), width: proportional(1.3, { minWidth: 0 }), renderCell: (account) => <EnforcementCell account={account} /> },
    // Outcome is the last column, so RegisterTable's LayoutContent end bleed (--spacing-6) reduces its inner width.
    { key: "outcome", header: tProvider("providers.common.outcome"), width: pixel(CHECK_RESULT_COLUMN_WIDTH + 32), renderCell: (account) => <OutcomeCell account={account} /> },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.common.selectedAccounts")}
      data={accounts}
      idKey="objectId"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function HolderKindCell({ item }: { item: EntraRoleHolder }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <TightStack>
      <Text>{holderKindLabels[item.kind]}</Text>
      {item.exclusion && (
        <Text type="supporting" color="secondary">
          {tProvider("providers.entra.until")} <DateText value={item.exclusion.expiresOn} /> · <bdi>{item.exclusion.reason}</bdi>
        </Text>
      )}
    </TightStack>
  );
}

function HoldersTable({ holders }: { holders: EntraRoleHolder[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const holder = (item: EntraRoleHolder) => (
    <EntraAccountIdentity
      objectId={item.objectId}
      displayName={item.displayName}
      userPrincipalName={item.userPrincipalName}
    />
  );
  const narrowColumns: TableColumn<EntraRoleHolder>[] = [{
    key: "holder",
    header: tProvider("providers.entra.roleHolder"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        {holder(item)}
        <Text type="supporting" color="secondary">
          {holderKindLabels[item.kind]}
          {item.exclusion && (
            <> {tProvider("providers.entra.until2")} <DateText value={item.exclusion.expiresOn} /> · <bdi>{item.exclusion.reason}</bdi></>
          )}
        </Text>
        <Roles roles={item.roles} empty={tProvider("providers.entra.noRoleObserved")} />
      </TightStack>
    ),
  }];
  const columns: TableColumn<EntraRoleHolder>[] = [
    { key: "holder", header: tProvider("providers.entra.roleHolder"), width: proportional(1.6), renderCell: holder },
    { key: "kind", header: tProvider("providers.entra.kind"), width: proportional(1), renderCell: (item) => <HolderKindCell item={item} /> },
    { key: "roles", header: tProvider("providers.entra.roles"), width: proportional(2), renderCell: (item) => <Roles roles={item.roles} empty={tProvider("providers.entra.noRoleObserved")} /> },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.entra.otherRoleHolders")}
      data={holders}
      idKey="objectId"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

/** The selected accounts and the outcome of each, with the time each fact was read. */
export function EntraAccounts({ accounts, lagHours, summary }: {
  accounts: EntraAccount[];
  lagHours: number;
  summary?: ReactNode;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <Region
      level={2}
      title={tProvider("providers.common.selectedAccounts")}
      meta={tProvider("providers.common.accountsCount", { count: accounts.length, amount: formatCount(accounts.length) })}
      description={tProvider("providers.entra.eachFactShowsWhenItWasReadRegistration", { v0: lagHours })}
    >
      {accounts.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={tProvider("providers.entra.addAccountsToTheAdministratorRosterToEvaluate")}
        >
          {tProvider("providers.entra.noSelectedAccountWasRead")}
        </EmptyState>
      ) : (
        <>
          {summary}
          <AccountsTable accounts={accounts} />
        </>
      )}
    </Region>
  );
}

/** Guests, service principals, excluded accounts and unselected member role holders: listed, never evaluated. */
export function EntraOtherHolders({ holders }: { holders: EntraRoleHolder[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <Region
      level={2}
      title={tProvider("providers.entra.otherRoleHoldersNotEvaluated")}
      meta={tProvider("providers.entra.holdersCount", { count: holders.length, amount: formatCount(holders.length) })}
      description={tProvider("providers.entra.guestsServicePrincipalsExcludedAccountsAndMemberRole")}
    >
      {holders.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={tProvider("providers.entra.noGuestServicePrincipalExcludedAccountOrMember")}
        >
          {tProvider("providers.entra.noOtherRoleHolders")}
        </EmptyState>
      ) : (
        <HoldersTable holders={holders} />
      )}
    </Region>
  );
}
