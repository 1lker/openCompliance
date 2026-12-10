import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { listControlPolicies } from "../policies/linksTransport";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { policyLinkKeys, useLinkQuery } from "../policies/queries";
import { workspaceHref } from "../routes/paths";
import { isAuthError } from "../shared/apiError";
import { DividerRows, Region, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

/** The policies linked to a control, each with its state and the revision in force. Linking happens on the policy. */
export default function ControlPolicies({ access, controlId, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const onNonAuthScopeError = useCallback((failure: unknown) => {
    if (!isAuthError(failure)) onAccessError(failure);
  }, [onAccessError]);
  const links = useLinkQuery(policyLinkKeys.controlPolicies(access, controlId),
    (signal) => listControlPolicies(access, controlId, signal), onNonAuthScopeError);
  const current = (links.data ?? []).filter((link) => link.current);

  return (
    <Region title="Policies" level={sectionLevel} headingId="control-policies-heading">
      {links.status === "loading" && !links.data && (
        <RegionSkeleton label="Loading linked policies" rows={2} />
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
        <DividerRows aria-label="Linked policies">
          {current.map((link) => (
            <TightStack key={link.id}>
              <Text as="span" weight="semibold" dir="auto">{link.policy.title}</Text>
              <PolicyStatus state={link.policy.state} revision={link.policy.currentRevision} />
              <InForceNote policy={link.policy} />
            </TightStack>
          ))}
        </DividerRows>
      )}
    </Region>
  );
}
