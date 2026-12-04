import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { listControlPolicies } from "../policies/linksTransport";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { Panel } from "../ui/Panel";

/** The policies linked to a control, each with its state and the revision in force. Linking happens on the policy. */
export default function ControlPolicies({ access, controlId, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const read = useCallback((signal: AbortSignal) => listControlPolicies(access, controlId, signal), [access, controlId]);
  const onAccessChange = useCallback((error?: ApiError) => { if (error) onAccessError(error); }, [onAccessError]);
  const links = useFrameworkResource(read, onAccessChange);
  const current = (links.data?.value ?? []).filter((link) => link.unlinkedAt === null);

  return (
    <VStack as="section" aria-labelledby="control-policies-heading" gap={2}>
      <Heading level={3} id="control-policies-heading">Policies</Heading>
      {links.status === "loading" && !links.data && <Text as="p" color="secondary">Loading linked policies</Text>}
      {links.status === "error" && (
        <Button label="Retry loading policies" variant="secondary" onClick={() => void links.load()} />
      )}
      {links.data && current.length === 0 && (
        <Text as="p" color="secondary">
          No policy is linked to this control. <Link href="/?view=policies" hasUnderline>Link one from Policies</Link>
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
