import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { roleLabels } from "../workspace-nav";
import ExampleRoleNotice from "./ExampleRoleNotice";
import { useExampleRoster } from "./useExampleRoster";

/** Lets a visitor of the example workspace enter any roster role from the sign-in page. */
export default function ExampleRoleChooser() {
  const roles = useExampleRoster(true);
  // Default installs answer 404, so nothing is shown until the example roster arrives;
  // the access-code form below stays usable meanwhile.
  if (roles.state.kind !== "ready") return null;
  return (
    <>
      <VStack as="section" gap={3} aria-labelledby="example-role-heading" className="example-role-chooser">
        <VStack gap={1}>
          <Heading level={2} id="example-role-heading">Example workspace</Heading>
          <Text type="supporting">Enter the synthetic example as any role. Each role opens on its assigned work.</Text>
        </VStack>
        <ExampleRoleNotice />
        <VStack gap={2}>
          {roles.state.roster.members.map((member) => (
            <Button
              key={member.memberId}
              label={`Continue as ${roleLabels[member.role]}`}
              variant="secondary"
              width="100%"
              className="example-role-option"
              isLoading={roles.pendingMemberId === member.memberId}
              isDisabled={roles.pendingMemberId !== null}
              onClick={() => roles.switchTo(member)}
            />
          ))}
        </VStack>
      </VStack>
      <Divider />
    </>
  );
}
