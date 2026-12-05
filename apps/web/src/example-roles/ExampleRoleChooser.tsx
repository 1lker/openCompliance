import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { signInHref } from "../workspace-session/useSignInLanding";
import { roleLabels } from "../workspace-nav";
import ExampleRoleNotice from "./ExampleRoleNotice";
import { exampleRoleSummaries } from "./transport";
import { useExampleRoster } from "./useExampleRoster";

/**
 * Lets a visitor of the example workspace enter any roster role from the sign-in page. Entering a role is a
 * sign-in: it keeps the address the visitor asked for, as `requested` names it, by the rule of `signInHref`.
 */
export default function ExampleRoleChooser({ requested }: { requested: string }) {
  const roles = useExampleRoster(true);
  // Default installs answer 404, so nothing is shown until the example roster arrives;
  // the access-code form below stays usable meanwhile.
  if (roles.state.kind !== "ready") return null;
  return (
    <>
      <VStack as="section" gap={3} aria-labelledby="example-role-heading" className="example-role-chooser">
        <VStack gap={1}>
          <Heading level={2} id="example-role-heading">Example workspace</Heading>
          <Text type="supporting">Choose a role to sign in as that person. Every record here is synthetic.</Text>
        </VStack>
        <ExampleRoleNotice />
        <div className="example-role-list">
          <List hasDividers density="spacious" aria-label="Roles in the example workspace">
            {roles.state.roster.members.map((member) => (
              <ListItem
                key={member.memberId}
                label={
                  <HStack gap={2} wrap="wrap" vAlign="center">
                    <Text type="label" weight="semibold">{roleLabels[member.role]}</Text>
                    <Text type="supporting">{member.displayName}</Text>
                  </HStack>
                }
                description={<Text type="supporting">{exampleRoleSummaries[member.role]}</Text>}
                endContent={roles.pendingMemberId === member.memberId
                  ? <Spinner size="sm" aria-label={`Entering as ${roleLabels[member.role]}`} />
                  : <Icon icon="chevronRight" size="sm" />}
                isDisabled={roles.pendingMemberId !== null}
                onClick={() => roles.switchTo(member, (access) => signInHref(access, requested))}
              />
            ))}
          </List>
        </div>
      </VStack>
      <Divider />
    </>
  );
}
