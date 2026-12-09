import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { MemberPerson } from "../people/useMemberPeople";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, InlineRow, Region, RegisterTable, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import LinkControlsDrawer from "./LinkControlsDrawer";
import { listPolicyControls, unlinkPolicyControl, type PolicyControlLink } from "./linksTransport";
import { invalidateLinkReads, policyLinkKeys, reportAccessError, useLinkQuery } from "./queries";
import { RequirementCodes } from "./RequiredPolicies";
import type { Policy } from "./transport";

/** The controls a policy supports, with the requirements each is mapped to, and the links that were ended. */
export default function PolicyControls({ access, policy, canWrite, canManage = true, onAccessChange }: {
  access: WorkspaceAccess;
  policy: Policy;
  canWrite: boolean;
  canManage?: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const onAccessError = useMemo(() => reportAccessError(onAccessChange), [onAccessChange]);
  const links = useLinkQuery(policyLinkKeys.policyControls(access, policy.id),
    (signal) => listPolicyControls(access, policy.id, signal), onAccessError);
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
  const toast = useActionToast();
  const [linking, setLinking] = useState(false);
  const [error, setError] = useState("");
  const request = useRef<{ link: string; id: string } | undefined>(undefined);
  const busy = unlinkLink.isPending;
  const all = links.data ?? [];
  // On its own policy a link stays listed until it is ended, so a retired policy's links can still be ended.
  const current = all.filter((link) => link.unlinkedAt === null);
  const ended = all.filter((link) => link.unlinkedAt !== null);
  const retired = policy.retiredAt !== null;

  async function unlink(link: PolicyControlLink) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy || links.status === "unavailable") return;
    if (request.current?.link !== link.id) request.current = { link: link.id, id: createRequestId() };
    setError("");
    try {
      await unlinkLink.mutateAsync({ link, requestId: request.current.id, signal: withRequestTimeout(signal) });
      request.current = undefined;
      toast.done(`Unlinked from ${link.controlTitle}. The earlier link stays in this policy's history.`);
    } catch (failure) {
      if (!signal.aborted && !links.rejectScope(failure)) setError("Could not unlink the control. Try again.");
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
      items={[{ label: "Unlink", variant: "destructive", isDisabled: !canWrite || busy, onClick: () => void unlink(link) }]} />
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
          <Button label="Link controls" variant="secondary" isDisabled={!canWrite || retired || !links.data}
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
          <Banner status="error" role="alert" title="Could not load the linked controls."
            endContent={<Button label="Retry" variant="secondary" onClick={links.refetch} />} />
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
      {canManage && (
        <LinkControlsDrawer access={access} isOpen={linking}
          start={{ policyId: policy.id, controls: [], linked: new Set(current.map((link) => link.controlId)) }}
          onClose={() => setLinking(false)} onScopeFailure={links.rejectScope}
          onLinked={(created) => {
            setLinking(false);
            toast.done(created.length === 1 ? `Linked to ${created[0]?.controlTitle ?? "the control"}.` : `Linked to ${created.length} controls.`);
          }} />
      )}
    </Region>
  );
}
