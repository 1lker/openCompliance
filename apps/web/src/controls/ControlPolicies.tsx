import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { packKeys } from "../framework-packs/queries";
import { listControlPolicies, unlinkPolicyControl, type PolicyControlLink } from "../policies/linksTransport";
import { policyRecordHref } from "../policies/policyRoute";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { invalidateLinkReads, policyLinkKeys, useLinkQuery } from "../policies/queries";
import { isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import LinkPolicyDrawer from "./LinkPolicyDrawer";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

/** The policies linked to a control, with in-place linking and unlinking through the Policies link API. */
export default function ControlPolicies({ access, controlId, controlTitle, isRetired = false, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  controlTitle?: string;
  isRetired?: boolean;
  onAccessError: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const canManage = !isRetired && meets(access, MANAGE_CONTROL_REQUIRES);
  const canOpenPolicies = !lacksViewCapability(access, "policies");
  const [linking, setLinking] = useState(false);
  const linkButton = useRef<HTMLButtonElement>(null);
  const hadDrawer = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const unlinkRequest = useRef<{ linkId: string; id: string } | undefined>(undefined);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const onNonAuthScopeError = useCallback((failure: unknown) => {
    if (!isAuthError(failure)) onAccessError(failure);
  }, [onAccessError]);

  const links = useLinkQuery(
    policyLinkKeys.controlPolicies(access, controlId),
    (signal) => listControlPolicies(access, controlId, signal),
    onNonAuthScopeError,
  );

  const unlinkMutation = useMutation({
    mutationFn: ({ link, requestId, signal }: { link: PolicyControlLink; requestId: string; signal: AbortSignal }) =>
      unlinkPolicyControl(access, link, requestId, signal),
    onSuccess: (ended) => Promise.all([
      invalidateLinkReads(queryClient, access, ended.policy.policyId, [ended]),
      queryClient.invalidateQueries({ queryKey: packKeys.all(access) }),
    ]),
  });

  const current = useMemo(
    () => (links.data ?? []).filter((link) => link.current),
    [links.data],
  );
  const linkedPolicyIds = useMemo(
    () => new Set(current.map((link) => link.policy.policyId)),
    [current],
  );
  const busy = unlinkMutation.isPending;

  useLayoutEffect(() => {
    const wasOpen = hadDrawer.current;
    hadDrawer.current = linking;
    if (wasOpen && !linking) {
      return focusAfterClosingModals(() => linkButton.current);
    }
  }, [linking]);

  async function unlink(link: PolicyControlLink) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy || links.status === "unavailable") return;
    if (unlinkRequest.current?.linkId !== link.id) {
      unlinkRequest.current = { linkId: link.id, id: createRequestId() };
    }
    try {
      await unlinkMutation.mutateAsync({
        link,
        requestId: unlinkRequest.current.id,
        signal: withRequestTimeout(signal),
      });
      if (signal.aborted) return;
      unlinkRequest.current = undefined;
      toast.done(`Unlinked ${link.policy.title}.`);
    } catch (failure) {
      if (signal.aborted || links.rejectScope(failure)) return;
      toast.failed(`Could not unlink ${link.policy.title}.`, { retry: () => void unlink(link) });
    }
  }

  return (
    <Region
      title="Policies"
      level={sectionLevel}
      headingId="control-policies-heading"
      actions={canManage && links.data ? (
        <Button
          ref={linkButton}
          label="Link policy"
          variant="secondary"
          isDisabled={links.status === "loading" || linking || busy}
          onClick={() => setLinking(true)}
        />
      ) : undefined}
    >
      <OverlayPresence value={canManage && linking}>
        <LinkPolicyDrawer
          access={access}
          controlId={controlId}
          controlTitle={controlTitle}
          linkedPolicyIds={linkedPolicyIds}
          isOpen
          onClose={() => setLinking(false)}
          onScopeFailure={links.rejectScope}
          onLinked={(created) => {
            setLinking(false);
            toast.done(created.length === 1
              ? `Linked ${created[0]?.policy.title ?? "policy"}.`
              : `Linked ${created.length} policies.`);
          }}
        />
      </OverlayPresence>
      {links.status === "loading" && !links.data && (
        <RegionSkeleton label="Loading linked policies" rows={2} />
      )}
      {links.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load linked policies."
          onRetry={links.refetch}
        />
      )}
      {links.data && current.length === 0 && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No policies linked"
          description={canManage
            ? "Link a policy that supports this control."
            : "No policies are linked to this control."}
        />
      )}
      {current.length > 0 && (
        <Rows aria-label="Linked policies">
          {current.map((link) => (
            <ListItem
              key={link.id}
              label={canOpenPolicies ? (
                <Link href={policyRecordHref(link.policy.policyId)} hasUnderline>
                  {link.policy.title}
                </Link>
              ) : (
                <Text as="span" weight="semibold" dir="auto">{link.policy.title}</Text>
              )}
              description={(
                <TightStack>
                  <PolicyStatus state={link.policy.state} revision={link.policy.currentRevision} />
                  <InForceNote policy={link.policy} />
                </TightStack>
              )}
              endContent={canManage ? (
                <MoreMenu
                  label={`More actions for ${link.policy.title}`}
                  isDisabled={busy || linking}
                  items={[{
                    label: "Unlink",
                    variant: "destructive",
                    onClick: () => void unlink(link),
                  }]}
                />
              ) : undefined}
            />
          ))}
        </Rows>
      )}
    </Region>
  );
}
