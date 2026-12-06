import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { listControlPolicies } from "../policies/linksTransport";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { policyLinkKeys, useLinkQuery } from "../policies/queries";
import { workspaceHref } from "../routes/paths";
import { Panel } from "../ui/Panel";
import { useControlSectionLevel } from "./outline";

/** The policies linked to a control, each with its state and the revision in force. Linking happens on the policy. */
export default function ControlPolicies({ access, controlId, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const links = useLinkQuery(policyLinkKeys.controlPolicies(access, controlId),
    (signal) => listControlPolicies(access, controlId, signal), onAccessError);
  const current = (links.data ?? []).filter((link) => link.current);

  return (
    <VStack as="section" aria-labelledby="control-policies-heading" gap={2}>
      <Heading level={sectionLevel} id="control-policies-heading">Policies</Heading>
      {links.status === "loading" && !links.data && <Text as="p" color="secondary">Loading linked policies</Text>}
      {links.status === "error" && (
        <Button label="Retry" variant="secondary" onClick={links.refetch} />
      )}
      {links.data && current.length === 0 && (
        <Text as="p" color="secondary">
          No policy is linked to this control. <Link href={workspaceHref("policies")} hasUnderline>Link one from Policies</Link>
        </Text>
      )}
      {current.length > 0 && (
        <Panel as="ul" layout="rows" aria-label="Linked policies">
          {current.map((link) => (
            <li key={link.id}>
              <VStack gap={1}>
                <Text as="span" weight="semibold" dir="auto">{link.policy.title}</Text>
                <PolicyStatus state={link.policy.state} revision={link.policy.currentRevision} />
                <InForceNote policy={link.policy} />
              </VStack>
            </li>
          ))}
        </Panel>
      )}
    </VStack>
  );
}
