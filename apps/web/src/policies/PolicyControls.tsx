import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { MemberPerson } from "../people/useMemberPeople";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, InlineRow, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import LinkControlsDrawer from "./LinkControlsDrawer";
import { linkPolicyControls, listPolicyControls, unlinkPolicyControl, type PolicyControlLink } from "./linksTransport";
import { invalidateLinkReads, policyLinkKeys, useLinkQuery } from "./queries";
import { RequirementCodes } from "./RequiredPolicies";
import type { Policy } from "./transport";

/** The controls a policy supports, with the requirements each is mapped to, and the links that were ended. */
export default function PolicyControls({ access, policy, canWrite, canManage = true }: {
  access: WorkspaceAccess;
  policy: Policy;
  canWrite: boolean;
  canManage?: boolean;
}) {
  const queryClient = useQueryClient();
  const links = useLinkQuery(policyLinkKeys.policyControls(access, policy.id),
    (signal) => listPolicyControls(access, policy.id, signal));
  const lifetime = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);
  const unlinkLink = useMutation({
    mutationFn: ({ link, requestId, signal }: { link: PolicyControlLink; requestId: string; signal: AbortSignal }) =>
      unlinkPolicyControl(access, link, requestId, signal),
    onSuccess: (ended) => invalidateLinkReads(queryClient, access, policy.id, [ended]),
  });
  const relinkLink = useMutation({
    mutationFn: ({ controlId, requestId, signal }: { controlId: string; requestId: string; signal: AbortSignal }) =>
      linkPolicyControls(access, policy.id, [controlId], requestId, signal),
    onSuccess: (created) => invalidateLinkReads(queryClient, access, policy.id, created),
  });
  const toast = useActionToast();
  const [linking, setLinking] = useState(false);
  const [confirmUnlink, setConfirmUnlink] = useState<PolicyControlLink | null>(null);
  const [confirmError, setConfirmError] = useState("");
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const relinkRequest = useRef<{ key: string; id: string } | undefined>(undefined);
  const relinkPending = useRef(false);
  const busy = unlinkLink.isPending || relinkLink.isPending;
  const all = links.data ?? [];
  // On its own policy a link stays listed until it is ended, so a retired policy's links can still be ended.
  const current = all.filter((link) => link.unlinkedAt === null);
  const ended = all.filter((link) => link.unlinkedAt !== null);
  const retired = policy.retiredAt !== null;

  async function relink(link: PolicyControlLink) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || relinkPending.current || links.status === "unavailable") return;
    const requestKey = `${policy.id}:${link.controlId}`;
    if (relinkRequest.current?.key !== requestKey) {
      relinkRequest.current = { key: requestKey, id: createRequestId() };
    }
    relinkPending.current = true;
    setError("");
    try {
      await relinkLink.mutateAsync({
        controlId: link.controlId,
        requestId: relinkRequest.current.id,
        signal: withRequestTimeout(signal),
      });
      relinkRequest.current = undefined;
      toast.done(`Linked to ${link.controlTitle}.`);
    } catch (failure) {
      if (!signal.aborted && !links.rejectScope(failure)) {
        toast.failed(`Could not relink ${link.controlTitle}.`, { retry: () => void relink(link) });
      }
    } finally {
      relinkPending.current = false;
    }
  }

  async function unlink(link: PolicyControlLink, fromConfirm = false) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy || links.status === "unavailable") return;
    const requestKey = `${policy.id}:${link.id}`;
    if (request.current?.key !== requestKey) request.current = { key: requestKey, id: createRequestId() };
    setError("");
    setConfirmError("");
    try {
      await unlinkLink.mutateAsync({ link, requestId: request.current.id, signal: withRequestTimeout(signal) });
      request.current = undefined;
      if (fromConfirm) setConfirmUnlink(null);
      if (retired) {
        toast.done(`Unlinked from ${link.controlTitle}.`);
      } else {
        toast.done(`Unlinked from ${link.controlTitle}.`, { undo: () => void relink(link) });
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (links.rejectScope(failure)) {
        if (fromConfirm) setConfirmUnlink(null);
        return;
      }
      const message = "Could not unlink the control. Try again.";
      if (fromConfirm) setConfirmError(message);
      else setError(message);
    }
  }

  const canOpenControls = !lacksViewCapability(access, "controls");
  const control = (link: PolicyControlLink) => (
    <TightStack>
      {canOpenControls ? (
        <Link href={controlHref(link.controlId)} hasUnderline>{link.controlTitle}</Link>
      ) : (
        <Text as="span" dir="auto">{link.controlTitle}</Text>
      )}
      <RequirementCodes requirements={link.requirements} />
    </TightStack>
  );
  const linked = (link: PolicyControlLink) => (
    <InlineRow>
      <Text as="span" type="supporting" color="secondary"><DateText value={link.linkedAt} /> by</Text>
      <MemberPerson person={link.linkedBy} />
      <Text as="span" type="supporting" color="secondary">at revision {link.policyRevision}</Text>
    </InlineRow>
  );
  const menu = (link: PolicyControlLink) => (
    <MoreMenu label={`More actions for ${link.controlTitle}`}
      items={[{
        label: "Unlink",
        variant: "destructive",
        isDisabled: !canWrite || busy,
        onClick: () => {
          if (retired) {
            setConfirmError("");
            setConfirmUnlink(link);
          } else {
            void unlink(link);
          }
        },
      }]} />
  );
  const wideColumns: TableColumn<PolicyControlLink>[] = [
    { key: "control", header: "Control", width: proportional(2, { minWidth: 220 }), renderCell: control },
    { key: "linked", header: "Linked", width: proportional(1, { minWidth: 200 }), renderCell: linked },
    ...(canManage ? [{ key: "actions", header: "Actions", width: pixel(96), renderCell: menu }] : []),
  ];
  const narrowColumns: TableColumn<PolicyControlLink>[] = [
    {
      key: "control",
      header: "Control",
      width: proportional(1),
      renderCell: (link) => (
        <InlineRow justify="between" vAlign="start">
          <TightStack>{control(link)}{linked(link)}</TightStack>
          {canManage && menu(link)}
        </InlineRow>
      ),
    },
  ];

  return (
    <Region
      title="Controls this policy supports"
      actions={
        canManage ? (
          <Button label="Link controls" variant="secondary" isDisabled={!canWrite || retired || !links.data || busy}
            onClick={() => setLinking(true)} />
        ) : undefined
      }
    >
      <ContentStack>
        {links.status === "loading" && !links.data && (
          <RegionSkeleton label="Loading linked controls" rows={2} />
        )}
        {error && <Banner status="error" role="alert" title={error} />}
        {links.status === "error" && (
          <PageFailure
            kind="load"
            title="Could not load the linked controls."
            onRetry={links.refetch}
          />
        )}
        {links.data && current.length === 0 && (
          <EmptyState title="Not linked to a control" headingLevel={3} isCompact
            description={
              retired
                ? "This policy is retired."
                : canManage
                  ? "Link the controls this policy supports. It then counts for the requirements they are mapped to."
                  : "No controls are linked to this policy yet."
            } />
        )}
        {current.length > 0 && (
          <RegisterTable
            kind="records"
            aria-label="Linked controls"
            data={current}
            idKey="id"
            emptyState={false}
            columns={wideColumns}
            narrowColumns={narrowColumns}
          />
        )}
        {ended.length > 0 && (
          <Region title="Earlier links" headingId="policy-controls-ended-heading" level={3}>
            <DividerRows>
              {ended.map((link) => (
                <TightStack key={link.id}>
                  <Text as="span" dir="auto">{link.controlTitle}</Text>
                  <InlineRow>
                    <Text as="span" type="supporting" color="secondary">
                      Linked <DateText value={link.linkedAt} />, unlinked {link.unlinkedAt && <DateText value={link.unlinkedAt} />} by
                    </Text>
                    <MemberPerson person={link.unlinkedBy} />
                  </InlineRow>
                </TightStack>
              ))}
            </DividerRows>
          </Region>
        )}
      </ContentStack>
      <OverlayPresence value={canManage && linking}>
        <LinkControlsDrawer access={access} isOpen
          start={{ policyId: policy.id, controls: [], linked: new Set(current.map((link) => link.controlId)) }}
          onClose={() => setLinking(false)} onScopeFailure={links.rejectScope}
          onLinked={(created) => {
            setLinking(false);
            toast.done(created.length === 1 ? `Linked to ${created[0]?.controlTitle ?? "the control"}.` : `Linked to ${created.length} controls.`);
          }} />
      </OverlayPresence>
      <OverlayPresence value={confirmUnlink}>
        {(activeLink) => (
          <ConfirmDialog
            isOpen
            title={`Unlink ${activeLink.controlTitle}?`}
            description="This policy is retired, so the control cannot be linked again. The earlier link stays in this policy's history."
            actionLabel="Unlink"
            actionVariant="destructive"
            isBusy={unlinkLink.isPending}
            error={confirmError || undefined}
            onClose={() => {
              setConfirmError("");
              setConfirmUnlink(null);
            }}
            onConfirm={() => void unlink(activeLink, true)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
