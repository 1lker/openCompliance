import { Icon } from "@astryxdesign/core/Icon";
import { ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { Region, Rows } from "../ui/layout";
import { Person } from "../ui/Person";
import { signInHref } from "../workspace-session/useSignInLanding";
import { roleLabels } from "../workspace-nav";
import ExampleRoleNotice from "./ExampleRoleNotice";
import { exampleRoleSummaries } from "./transport";
import { useExampleRoster } from "./useExampleRoster";

/**
 * Lets a visitor of the example workspace enter any roster role from the sign-in page. Entering a role is a
 * sign-in: it keeps the address the visitor asked for, as `requested` names it, by the rule of `signInHref`.
 */
export default function ExampleRoleChooser({
  requested,
  unknownHref,
}: {
  requested: string;
  unknownHref?: string;
}) {
  const roles = useExampleRoster(true);
  // Default installs answer 404, so nothing is shown until the example roster arrives;
  // the access-code form below stays usable meanwhile.
  if (roles.state.kind !== "ready") return null;
  return (
    <Region
      title="Example workspace"
      headingId="example-role-heading"
      description={roles.state.roster.readOnly
        ? "Choose a role to sign in as that person and look around. Every record here is synthetic, and this public demo is read-only."
        : "Choose a role to sign in as that person. Every record here is synthetic."}
    >
      <ExampleRoleNotice />
      <Rows aria-label="Roles in the example workspace">
        {roles.state.roster.members.map((member) => (
          <ListItem
            key={member.memberId}
            label={(
              <Person
                person={{ id: member.memberId, displayName: member.displayName }}
                secondary={roleLabels[member.role]}
                inline
              />
            )}
            description={<Text type="supporting" color="secondary">{exampleRoleSummaries[member.role]}</Text>}
            endContent={roles.pendingMemberId === member.memberId
              ? <Spinner size="sm" aria-label={`Entering as ${member.displayName}`} />
              : <Icon icon="chevronRight" size="sm" />}
            isDisabled={roles.pendingMemberId !== null}
            onClick={() => roles.switchTo(member, (access) => signInHref(access, requested, unknownHref))}
          />
        ))}
      </Rows>
    </Region>
  );
}
