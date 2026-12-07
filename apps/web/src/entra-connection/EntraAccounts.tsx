import { EmptyState } from "@astryxdesign/core/EmptyState";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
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
    <VStack gap={0.5}>
      {name ? (
        <Person
          person={{ id: "", displayName: name }}
          secondary={displayName?.trim() && userPrincipalName ? <bdi>{userPrincipalName}</bdi> : undefined}
        />
      ) : (
        <Text color="secondary">{NAME_NOT_READ_LABEL}</Text>
      )}
      <Text type="supporting" color="secondary">ID {truncateMiddle(objectId)}</Text>
    </VStack>
  );
}

function Roles({ roles, empty }: { roles: EntraRoleHolding[]; empty: string }) {
  if (roles.length === 0) return <Text color="secondary">{empty}</Text>;
  return (
    <VStack gap={1} as="ul">
      {roles.map((holding) => (
        <li key={`${holding.role}:${holding.held}:${holding.scope}`}>
          <VStack gap={0}>
            <Text><bdi>{holding.role}</bdi></Text>
            <Text type="supporting" color="secondary">
              {heldLabels[holding.held]}
              {holding.scope !== "tenant" && <> · {scopeLabels[holding.scope]}</>}
            </Text>
          </VStack>
        </li>
      ))}
    </VStack>
  );
}

function Fact({ caption, children }: { caption: string; children: ReactNode }) {
  return (
    <VStack gap={0.5}>
      <Text type="supporting" color="secondary">{caption}</Text>
      {children}
    </VStack>
  );
}

function RolesCell({ account }: { account: EntraAccount }) {
  return (
    <VStack gap={1}>
      <Roles roles={account.roles} empty={account.excluded === "no_role" ? "Holds no role" : "No role observed"} />
      <ObservedAt value={account.rolesObservedAt} />
    </VStack>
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
    <VStack gap={0.5}>
      <Text>{capabilityLabels[capability]}</Text>
      {withRegistration && !saidByCapability && (
        <Text type="supporting" color="secondary">
          {registeredLabel(registered)}
          {methods.length > 0 && <> · <bdi>{methods.join(", ")}</bdi></>}
        </Text>
      )}
      <ObservedAt value={account.registrationObservedAt} />
    </VStack>
  );
}

/** MFA registered is weaker than MFA capable and is its own fact: the state, then the methods Microsoft lists. */
function RegisteredCell({ account }: { account: EntraAccount }) {
  const { registered, methods } = account;
  return (
    <VStack gap={0.5}>
      <Text>{registeredLabel(registered)}</Text>
      {methods.length > 0 && <Text type="supporting" color="secondary"><bdi>{methods.join(", ")}</bdi></Text>}
    </VStack>
  );
}

function EnforcementCell({ account }: { account: EntraAccount }) {
  const { enforcement, enforcedBy, policies } = account;
  return (
    <VStack gap={0.5}>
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
    </VStack>
  );
}

function OutcomeCell({ account }: { account: EntraAccount }) {
  if (account.outcome === "excluded") {
    return (
      <VStack gap={0.5}>
        <Text>{account.excluded ? exclusionLabels[account.excluded] : "Excluded"}</Text>
        {account.excluded === "disabled" && <ObservedAt value={account.accountObservedAt} />}
      </VStack>
    );
  }
  return <CheckResultBadge result={account.outcome} />;
}

function AccountsTable({ accounts }: { accounts: EntraAccount[] }) {
  const isNarrow = useIsNarrow();
  const person = (account: EntraAccount) => (
    <Holder objectId={account.objectId} displayName={account.displayName} userPrincipalName={account.userPrincipalName} />
  );
  const columns: TableColumn<EntraAccount>[] = isNarrow
    ? [{
      key: "account",
      header: "Account",
      width: proportional(1),
      renderCell: (account) => (
        <VStack gap={2}>
          {person(account)}
          <Fact caption="Roles"><RolesCell account={account} /></Fact>
          <Fact caption="MFA capable"><CapabilityCell account={account} /></Fact>
          <Fact caption="MFA registered"><RegisteredCell account={account} /></Fact>
          <Fact caption="Enforcement"><EnforcementCell account={account} /></Fact>
          <Fact caption="Outcome"><OutcomeCell account={account} /></Fact>
        </VStack>
      ),
    }]
    : [
      { key: "account", header: "Account", width: proportional(1.6), renderCell: person },
      { key: "roles", header: "Roles", width: proportional(1.5), renderCell: (account) => <RolesCell account={account} /> },
      {
        key: "capable",
        header: "MFA capable",
        width: proportional(1.5),
        renderCell: (account) => <CapabilityCell account={account} withRegistration />,
      },
      { key: "enforcement", header: "Enforcement", width: proportional(1.5), renderCell: (account) => <EnforcementCell account={account} /> },
      { key: "outcome", header: "Outcome", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: (account) => <OutcomeCell account={account} /> },
    ];
  return (
    <Table aria-label="Selected accounts" data={accounts} idKey="objectId" density="compact" dividers="rows"
      hasHover verticalAlign="top" columns={columns} />
  );
}

function HoldersTable({ holders }: { holders: EntraRoleHolder[] }) {
  const isNarrow = useIsNarrow();
  const holder = (item: EntraRoleHolder) => <Holder objectId={item.objectId} displayName={item.displayName} />;
  const columns: TableColumn<EntraRoleHolder>[] = isNarrow
    ? [{
      key: "holder",
      header: "Role holder",
      width: proportional(1),
      renderCell: (item) => (
        <VStack gap={2}>
          {holder(item)}
          <Text type="supporting" color="secondary">{holderKindLabels[item.kind]}</Text>
          <Roles roles={item.roles} empty="No role observed" />
        </VStack>
      ),
    }]
    : [
      { key: "holder", header: "Role holder", width: proportional(1.6), renderCell: holder },
      { key: "kind", header: "Kind", width: proportional(1), renderCell: (item) => <Text>{holderKindLabels[item.kind]}</Text> },
      { key: "roles", header: "Roles", width: proportional(2), renderCell: (item) => <Roles roles={item.roles} empty="No role observed" /> },
    ];
  return (
    <Table aria-label="Other role holders" data={holders} idKey="objectId" density="compact" dividers="rows"
      hasHover verticalAlign="top" columns={columns} />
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
          description="The server's Microsoft Entra ID settings name the accounts this test evaluates. The administrator of the server selects them."
        />
      ) : (
        <VStack gap={4}>
          {summary}
          <AccountsTable accounts={accounts} />
        </VStack>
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
      description="Guests, service principals and accounts that are not selected hold these roles. They are listed so nothing is hidden, and the result does not depend on them."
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
