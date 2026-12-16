import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { truncateMiddle } from "../ui/truncate";
import type { EntraRoleHeld, EntraRoleHolding, EntraRoleScope } from "./transport";

/** Shown where Microsoft Graph returned no name: it is not a person with an avatar and not an empty name. */
export const NAME_NOT_READ_LABEL = connectorText("providers.entra.nameNotRead");

export const HELD_LABELS: Record<EntraRoleHeld, string> = {
  get active() { return connectorText("providers.common.active4"); },
  get eligible() { return connectorText("providers.entra.eligibleThroughPIM"); },
  get group() { return connectorText("providers.entra.throughAGroup"); },
};

/** A role scoped to part of the directory still makes the account an administrator there; a tenant-wide role needs no words. */
export const SCOPE_LABELS: Record<Exclude<EntraRoleScope, "tenant">, string> = {
  get administrative_unit() { return connectorText("providers.entra.scopedToAnAdministrativeUnit"); },
  get object() { return connectorText("providers.entra.scopedToOneDirectoryObject"); },
  get other() { return connectorText("providers.entra.scopedToPartOfTheDirectory"); },
};

export type EntraAccountIdentityInfo = {
  objectId: string;
  displayName: string | null;
  userPrincipalName?: string | null;
};

/** Short human-readable name for a Microsoft Entra ID account in menus, dialogs, and picker sorting. */
export function entraAccountLabel(identity: EntraAccountIdentityInfo): string {
  return identity.displayName?.trim()
    || identity.userPrincipalName?.trim()
    || truncateMiddle(identity.objectId);
}

/**
 * Formats observed Microsoft Entra ID directory roles concisely for roster tables and drawers:
 * active tenant-wide roles show only the role name; PIM eligibility, group membership, and
 * non-tenant scopes are added in parentheses, then deduplicated and comma-joined.
 */
export function formatEntraRoles(roles: readonly EntraRoleHolding[]): string {
  const formatted = roles.map((holding) => {
    const qualifiers: string[] = [];
    if (holding.held === "eligible") qualifiers.push(connectorText("providers.entra.eligibleThroughPIM2"));
    else if (holding.held === "group") qualifiers.push(connectorText("providers.entra.throughAGroup2"));
    if (holding.scope !== "tenant") qualifiers.push(SCOPE_LABELS[holding.scope].toLowerCase());
    return qualifiers.length > 0 ? `${holding.role} (${qualifiers.join(", ")})` : holding.role;
  });
  return [...new Set(formatted)].join(", ");
}

/**
 * A person is a name: the display name, else the sign-in name. With neither, the row says the name
 * was not read without rendering a fake person avatar. The object ID is plain, shortened secondary
 * text, never a copy chip in a list row. In `compact` mode (360 px stacked rows), the separate
 * `ID …` line is omitted whenever a trimmed display name or UPN is present so rows stay ≤ 3 layers.
 * The sign-in name breaks only at its separators, whether it is the name or the line under it.
 */
export function EntraAccountIdentity({
  objectId,
  displayName,
  userPrincipalName,
  compact = false,
  supporting,
}: EntraAccountIdentityInfo & {
  compact?: boolean;
  supporting?: ReactNode;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const trimmedDisplay = displayName?.trim() || "";
  const trimmedUpn = userPrincipalName?.trim() || "";
  const name = trimmedDisplay || trimmedUpn;
  const showIdLine = !compact || !name;

  if (!showIdLine && !supporting) {
    return (
      <Person
        person={{ id: "", displayName: name }}
        secondary={trimmedDisplay && trimmedUpn ? <bdi><BreakAtSeparators value={trimmedUpn} /></bdi> : undefined}
      />
    );
  }

  return (
    <TightStack>
      {name ? (
        <Person
          person={{ id: "", displayName: name }}
          secondary={trimmedDisplay && trimmedUpn ? <bdi><BreakAtSeparators value={trimmedUpn} /></bdi> : undefined}
        />
      ) : (
        <Text color="secondary">{NAME_NOT_READ_LABEL}</Text>
      )}
      {showIdLine && <Text type="supporting" color="secondary">{tProvider("providers.entra.id")} {truncateMiddle(objectId)}</Text>}
      {supporting}
    </TightStack>
  );
}
