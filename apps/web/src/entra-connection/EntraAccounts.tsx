import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { ContentStack, Region, RegisterTable, Rows, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge } from "../ui/status/CheckResultBadge";
import { truncateMiddle } from "../ui/truncate";
import type {
  EntraAccount,
  EntraCapability,
  EntraEnforcement,
  EntraEnforcementSource,
  EntraHolderKind,
  EntraRoleHolder,
  EntraRoleHolding,
  EntraRoleHeld,
  EntraRoleScope,
} from "./transport";

const heldLabels: Record<EntraRoleHeld, string> = {
  active: "Active",
  eligible: "Eligible through PIM",
  group: "Through a group",
};

/** A role scoped to part of the directory still makes the account an administrator there; a tenant-wide role needs no words. */
const scopeLabels: Record<Exclude<EntraRoleScope, "tenant">, string> = {
  administrative_unit: "Scoped to an administrative unit",
  object: "Scoped to one directory object",
  other: "Scoped to part of the directory",
};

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

/** Shown where Microsoft Graph returned no name: it is not a person with an avatar and not an empty name. */
const NAME_NOT_READ_LABEL = "Name not read";

/**
 * A person is a name: the display name, else the sign-in name. With neither, the row says the name was
 * not read. The object ID is plain, shortened secondary text, never a copy chip in a list row.
 */
function Holder({ objectId, displayName, userPrincipalName }: {
  objectId: string;
  displayName: string | null;
  userPrincipalName?: string | null;
}) {
  const name = displayName?.trim() || userPrincipalName?.trim() || "";
  return (
    <TightStack>
      {name ? (
        <Person
          person={{ id: "", displayName: name }}
          secondary={displayName?.trim() && userPrincipalName ? <bdi>{userPrincipalName}</bdi> : undefined}
        />
      ) : (
        <Text color="secondary">{NAME_NOT_READ_LABEL}</Text>
      )}
      <Text type="supporting" color="secondary">ID {truncateMiddle(objectId)}</Text>
    </TightStack>
  );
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
              {heldLabels[holding.held]}
              {holding.scope !== "tenant" && <> · {scopeLabels[holding.scope]}</>}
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
          {methods.length > 0 && <> · <bdi>{methods.join(", ")}</bdi></>}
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
      {methods.length > 0 && <Text type="supporting" color="secondary"><bdi>{methods.join(", ")}</bdi></Text>}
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
    <Holder objectId={account.objectId} displayName={account.displayName} userPrincipalName={account.userPrincipalName} />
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
    <Holder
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

/** Guests, service principals and accounts nobody selected: listed, never evaluated. */
export function EntraOtherHolders({ holders }: { holders: EntraRoleHolder[] }) {
  return (
    <Region
      level={2}
      title="Other role holders, not evaluated"
      meta={holders.length === 1 ? "1 holder" : `${holders.length} holders`}
      description="Guests, service principals and excluded accounts are not evaluated. Member accounts outside the roster keep coverage partial until decided."
    >
      {holders.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No other role holders"
          description="No guest, service principal or unselected account was found holding a role in this run."
        />
      ) : (
        <HoldersTable holders={holders} />
      )}
    </Region>
  );
}
