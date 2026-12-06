import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { listControlPolicies } from "../policies/linksTransport";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { policyLinkKeys, useLinkQuery } from "../policies/queries";
import { workspaceHref } from "../routes/paths";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

/** The policies linked to a control, each with its state and the revision in force. Linking happens on the policy. */
export default function ControlPolicies({ access, controlId, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const links = useLinkQuery(policyLinkKeys.controlPolicies(access, controlId),
    (signal) => listControlPolicies(access, controlId, signal), onAccessError);
  const current = (links.data ?? []).filter((link) => link.current);

  return (
    <Region title="Policies" level={sectionLevel} headingId="control-policies-heading">
      {links.status === "loading" && !links.data && (
        <Panel layout="rows" aria-busy>
          <VisuallyHidden role="status">Loading linked policies</VisuallyHidden>
          {[0, 1].map((row) => (
            <VStack key={row} gap={1} aria-hidden="true">
              <Skeleton width="min(55%, 15rem)" height="var(--spacing-4)" radius={1} />
              <Skeleton width="min(40%, 10rem)" height="var(--spacing-3)" radius={1} />
            </VStack>
          ))}
        </Panel>
      )}
      {links.status === "error" && (
        <Banner
          status="error"
          role="alert"
          title="Could not load linked policies."
          endContent={<Button label="Retry" variant="secondary" onClick={links.refetch} />}
        />
      )}
      {links.data && current.length === 0 && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No policies linked"
          description="Link a policy to this control from Policies."
          actions={<Link href={workspaceHref("policies")} hasUnderline>Link one from Policies</Link>}
        />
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
    </Region>
  );
}
