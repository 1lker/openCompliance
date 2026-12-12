import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ControlPeek from "../controls/ControlPeek";
import { controlHref } from "../controls/links";
import { ControlScopeError, listControlRevisions } from "../controls/transport";
import type { PeekedControlState } from "../controls/useControlRegister";
import { sessionScopeKey } from "../data/queryClient";
import { MemberPerson } from "../people/useMemberPeople";
import { isProgramRecordId } from "../program-scope/transport";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, InlineRow, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import LinkControlsDrawer from "./LinkControlsDrawer";
import { listPolicyControls, restorePolicyControl, unlinkPolicyControl, type PolicyControlLink } from "./linksTransport";
import { invalidateLinkReads, policyLinkKeys, useLinkQuery } from "./queries";
import { RequirementCodes } from "./RequiredPolicies";
import type { Policy } from "./transport";

function LinkedControlPeek({
  access,
  controlId,
  originLabel,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
}: {
  access: WorkspaceAccess;
  controlId: string;
  originLabel: string;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
  onClose: () => void;
}) {
  const validId = isProgramRecordId(controlId);
  const query = useQuery({
    queryKey: ["policy-linked-control-peek", ...sessionScopeKey(access), controlId] as const,
    enabled: validId,
    queryFn: ({ signal }) => listControlRevisions(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });

  const unavailable = query.isError && (
    query.error instanceof ControlScopeError
    || isNotFoundError(query.error)
    || isAuthError(query.error)
    || (query.error instanceof ApiError && query.error.status === 400)
  );
  const latest = !unavailable ? query.data?.revisions[0] : undefined;
  const loadedControl = latest && latest.id === controlId ? latest : undefined;

  let peekState: Exclude<PeekedControlState, { kind: "closed" }>;
  if (!validId) {
    peekState = { kind: "unavailable" };
  } else if (query.isPending && !loadedControl) {
    peekState = { kind: "loading" };
  } else if (unavailable) {
    peekState = { kind: "unavailable" };
  } else if (loadedControl) {
    peekState = {
      kind: "ready",
      control: loadedControl,
      refreshFailure: query.isError
        ? {
          loadedAt: query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined,
          onRetry: () => void query.refetch(),
          isRetrying: query.isRefetching,
        }
        : undefined,
    };
  } else if (query.isError) {
    peekState = { kind: "error", onRetry: () => void query.refetch() };
  } else {
    peekState = { kind: "unavailable" };
  }

  return (
    <ControlPeek
      access={access}
      peek={peekState}
      originLabel={originLabel}
      focusKey={controlId}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      onClose={onClose}
    />
  );
}

/** The controls a policy supports, with the requirements each is mapped to, and the links that were ended. */
export default function PolicyControls({ access, policy, canWrite, canManage = true }: {
  access: WorkspaceAccess;
  policy: Policy;
  canWrite: boolean;
  canManage?: boolean;
}) {
  const narrow = useIsNarrow();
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
  const restoreLink = useMutation({
    mutationFn: ({ link, unlinkRequestId, signal }: { link: PolicyControlLink; unlinkRequestId: string; signal: AbortSignal }) =>
      restorePolicyControl(access, link, unlinkRequestId, signal),
    onSuccess: (restored) => invalidateLinkReads(queryClient, access, policy.id, [restored]),
  });
  const toast = useActionToast();
  const [linking, setLinking] = useState(false);
  const [peekControlId, setPeekControlId] = useState<string | null>(null);
  const [confirmUnlink, setConfirmUnlink] = useState<PolicyControlLink | null>(null);
  const [confirmError, setConfirmError] = useState("");
  const [error, setError] = useState("");
  const request = useRef<{ key: string; id: string } | undefined>(undefined);
  const restoring = useRef(new Set<string>());
  const busy = unlinkLink.isPending || restoreLink.isPending;
  const all = links.data ?? [];
  // On its own policy a link stays listed until it is ended, so a retired policy's links can still be ended.
  const current = all.filter((link) => link.unlinkedAt === null);
  const ended = all.filter((link) => link.unlinkedAt !== null);
  const retired = policy.retiredAt !== null;

  const peekIndex = peekControlId ? current.findIndex((link) => link.controlId === peekControlId) : -1;
  const previousControlId = peekIndex > 0 ? current[peekIndex - 1]!.controlId : undefined;
  const nextControlId = peekIndex >= 0 && peekIndex + 1 < current.length ? current[peekIndex + 1]!.controlId : undefined;

  async function restore(link: PolicyControlLink, unlinkRequestId: string) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || restoring.current.has(link.id) || links.status === "unavailable") return;
    restoring.current.add(link.id);
    setError("");
    try {
      await restoreLink.mutateAsync({ link, unlinkRequestId, signal: withRequestTimeout(signal) });
      toast.done(`Link to ${link.controlTitle} restored.`);
    } catch (failure) {
      if (signal.aborted || links.rejectScope(failure)) return;
      const refusal = restoreRefusal(failure, link);
      if (refusal) {
        void invalidateLinkReads(queryClient, access, policy.id, [link]);
        toast.failed(refusal);
      } else {
        toast.failed(`Could not restore the link to ${link.controlTitle}.`, { retry: () => void restore(link, unlinkRequestId) });
      }
    } finally {
      restoring.current.delete(link.id);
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
      const unlinkRequestId = request.current.id;
      await unlinkLink.mutateAsync({ link, requestId: unlinkRequestId, signal: withRequestTimeout(signal) });
      request.current = undefined;
      if (peekControlId === link.controlId) setPeekControlId(null);
      if (fromConfirm) setConfirmUnlink(null);
      if (retired) {
        toast.done(`Unlinked from ${link.controlTitle}.`);
      } else {
        toast.done(`Unlinked from ${link.controlTitle}.`, { undo: () => void restore(link, unlinkRequestId) });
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
        <Link
          href={controlHref(link.controlId)}
          aria-current={peekControlId === link.controlId ? "true" : undefined}
          hasUnderline
          onClick={!narrow ? (event) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            setPeekControlId(link.controlId);
          } : undefined}
        >
          {link.controlTitle}
        </Link>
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
      <OverlayPresence value={!narrow && canOpenControls && peekControlId ? peekControlId : null}>
        {(activeControlId) => (
          <LinkedControlPeek
            access={access}
            controlId={activeControlId}
            originLabel={policy.title}
            hasNavigation={current.length > 1}
            onPrevious={previousControlId ? () => setPeekControlId(previousControlId) : undefined}
            onNext={nextControlId ? () => setPeekControlId(nextControlId) : undefined}
            onClose={() => setPeekControlId(null)}
          />
        )}
      </OverlayPresence>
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
            error={confirmError || undefined}
            isBusy={busy}
            onClose={() => { if (!busy) setConfirmUnlink(null); }}
            onConfirm={() => void unlink(activeLink, true)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}

function restoreRefusal(failure: unknown, link: PolicyControlLink): string | undefined {
  if (!(failure instanceof ApiError)) return undefined;
  if (failure.status === 409 && failure.code === "policy_retired") return "This policy is retired and can no longer be linked.";
  if (failure.status === 409 && failure.code === "policy_control_already_linked") return `Already linked to ${link.controlTitle}.`;
  if (failure.status === 404) return `${link.controlTitle} is no longer available.`;
  return undefined;
}
