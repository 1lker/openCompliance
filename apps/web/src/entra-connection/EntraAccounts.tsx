import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, type ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { ContentStack, Region, RegisterTable, Rows, TightStack } from "../ui/layout";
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
  capable: "Capable",
  registered_not_capable: "Registered, not capable",
  not_registered: "Not registered",
  not_read: "Not observed",
};

const enforcementLabels: Record<EntraEnforcement, string> = {
  enforced: "Enforced",
  not_enforced: "Not enforced",
  not_determined: "Not determined",
};

const enforcementSourceLabels: Record<EntraEnforcementSource, string> = {
  security_defaults: "Security defaults",
  conditional_access: "Conditional Access",
};

const holderKindLabels: Record<EntraHolderKind, string> = {
  guest: "Guest account",
  service_principal: "Service principal",
  not_selected: "Account not selected",
  excluded: "Excluded from roster",
};

const exclusionLabels: Record<NonNullable<EntraAccount["excluded"]>, string> = {
  disabled: "Excluded: disabled",
  no_role: "Excluded: holds no role",
};

/** A fact's own read time, so a reader sees how old each one is. */
function ObservedAt({ value }: { value: string }) {
  return <Text type="supporting" color="secondary">Read <DateText value={value} withTime /></Text>;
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

function Fact({ caption, children }: { caption: string; children: ReactNode }) {
  return (
    <TightStack>
      <Text type="supporting" color="secondary">{caption}</Text>
      {children}
    </TightStack>
  );
}

function RolesCell({ account }: { account: EntraAccount }) {
  return (
    <TightStack>
      <Roles roles={account.roles} empty={account.excluded === "no_role" ? "Holds no role" : "No role observed"} />
      <ObservedAt value={account.rolesObservedAt} />
    </TightStack>
  );
}

const registeredLabel = (registered: boolean | null) =>
  registered === null ? "Not observed" : registered ? "Registered" : "Not registered";

/** Microsoft Graph names authentication methods in camelCase (`microsoftAuthenticatorPush`); allow wrapping between words. */
function MethodList({ methods }: { methods: readonly string[] }) {
  return (
    <bdi>
      {methods.map((method, methodIndex) => (
        <Fragment key={`${method}-${methodIndex}`}>
          {methodIndex > 0 && ", "}
          {method.split(/(?<=[a-z0-9])(?=[A-Z])/).map((part, partIndex) => (
            <Fragment key={partIndex}>
              {partIndex > 0 && <wbr />}
              {part}
            </Fragment>
          ))}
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
  const { enforcement, enforcedBy, policies } = account;
  return (
    <TightStack>
      <Text>{enforcementLabels[enforcement]}</Text>
      {enforcement === "not_determined" && (
        <Text type="supporting" color="secondary">
          {policies.length > 0
            ? <>Conditional Access leaves it open: <bdi>{policies.join(", ")}</bdi></>
            : "Policy conditions or unread data leave it open"}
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
  if (account.outcome === "excluded") {
    return (
      <TightStack>
        <Text>{account.excluded ? exclusionLabels[account.excluded] : "Excluded"}</Text>
        {account.excluded === "disabled" && <ObservedAt value={account.accountObservedAt} />}
      </TightStack>
    );
  }
  return <CheckResultBadge result={account.outcome} />;
}

function AccountsTable({ accounts }: { accounts: EntraAccount[] }) {
  const person = (account: EntraAccount) => (
    <EntraAccountIdentity
      objectId={account.objectId}
      displayName={account.displayName}
      userPrincipalName={account.userPrincipalName}
    />
  );
  const narrowColumns: TableColumn<EntraAccount>[] = [{
    key: "account",
    header: "Account",
    width: proportional(1),
    renderCell: (account) => (
      <ContentStack>
        {person(account)}
        <Fact caption="Roles"><RolesCell account={account} /></Fact>
        <Fact caption="MFA capable"><CapabilityCell account={account} /></Fact>
        <Fact caption="MFA registered"><RegisteredCell account={account} /></Fact>
        <Fact caption="Enforcement"><EnforcementCell account={account} /></Fact>
        <Fact caption="Outcome"><OutcomeCell account={account} /></Fact>
      </ContentStack>
    ),
  }];
  const columns: TableColumn<EntraAccount>[] = [
    { key: "account", header: "Account", width: proportional(1.6, { minWidth: 0 }), renderCell: person },
    { key: "roles", header: "Roles", width: proportional(1.5, { minWidth: 0 }), renderCell: (account) => <RolesCell account={account} /> },
    {
      key: "capable",
      header: "MFA capable",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (account) => <CapabilityCell account={account} withRegistration />,
    },
    { key: "enforcement", header: "Enforcement", width: proportional(1.5, { minWidth: 0 }), renderCell: (account) => <EnforcementCell account={account} /> },
    // Outcome is the last column, so RegisterTable's LayoutContent end bleed (--spacing-6) reduces its inner width.
    { key: "outcome", header: "Outcome", width: pixel(CHECK_RESULT_COLUMN_WIDTH + 32), renderCell: (account) => <OutcomeCell account={account} /> },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Selected accounts"
      data={accounts}
      idKey="objectId"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function HolderKindCell({ item }: { item: EntraRoleHolder }) {
  return (
    <TightStack>
      <Text>{holderKindLabels[item.kind]}</Text>
      {item.exclusion && (
        <Text type="supporting" color="secondary">
          Until <DateText value={item.exclusion.expiresOn} /> · <bdi>{item.exclusion.reason}</bdi>
        </Text>
      )}
    </TightStack>
  );
}

function HoldersTable({ holders }: { holders: EntraRoleHolder[] }) {
  const holder = (item: EntraRoleHolder) => (
    <EntraAccountIdentity
      objectId={item.objectId}
      displayName={item.displayName}
      userPrincipalName={item.userPrincipalName}
    />
  );
  const narrowColumns: TableColumn<EntraRoleHolder>[] = [{
    key: "holder",
    header: "Role holder",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        {holder(item)}
        <Text type="supporting" color="secondary">
          {holderKindLabels[item.kind]}
          {item.exclusion && (
            <> · Until <DateText value={item.exclusion.expiresOn} /> · <bdi>{item.exclusion.reason}</bdi></>
          )}
        </Text>
        <Roles roles={item.roles} empty="No role observed" />
      </TightStack>
    ),
  }];
  const columns: TableColumn<EntraRoleHolder>[] = [
    { key: "holder", header: "Role holder", width: proportional(1.6), renderCell: holder },
    { key: "kind", header: "Kind", width: proportional(1), renderCell: (item) => <HolderKindCell item={item} /> },
    { key: "roles", header: "Roles", width: proportional(2), renderCell: (item) => <Roles roles={item.roles} empty="No role observed" /> },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Other role holders"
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
  return (
    <Region
      level={2}
      title="Selected accounts"
      meta={accounts.length === 1 ? "1 account" : `${accounts.length} accounts`}
      description={`Each fact shows when it was read. Registration details can lag a change by up to ${lagHours} hours, as Microsoft documents, so a recent change may not show yet.`}
    >
      {accounts.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No selected account was read"
          description="Add accounts to the administrator roster to evaluate them on the next run."
        />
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
  return (
    <Region
      level={2}
      title="Other role holders, not evaluated"
      meta={holders.length === 1 ? "1 holder" : `${holders.length} holders`}
      description="Guests, service principals, excluded accounts and member role holders outside the roster."
    >
      {holders.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No other role holders"
          description="No guest, service principal, excluded account or member outside the roster held a role in this run."
        />
      ) : (
        <HoldersTable holders={holders} />
      )}
    </Region>
  );
}
