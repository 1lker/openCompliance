import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { newRequestId } from "../framework-packs/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { bounded } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Panel } from "../ui/Panel";
import LinkControlsDrawer from "./LinkControlsDrawer";
import { listPolicyControls, unlinkPolicyControl, type PolicyControlLink } from "./linksTransport";
import { invalidateLinkReads, policyLinkKeys, reportAccessError, useLinkQuery } from "./queries";
import { RequirementCodes } from "./RequiredPolicies";
import type { Policy } from "./transport";
import { useNarrowViewport } from "./useNarrowViewport";

function controlHref(link: PolicyControlLink) {
  return workspaceHref("controls", { control: link.controlId });
}

/** The controls a policy supports, with the requirements each is mapped to, and the links that were ended. */
export default function PolicyControls({ access, policy, canWrite, onAccessChange }: {
  access: WorkspaceAccess;
  policy: Policy;
  canWrite: boolean;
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
  const narrow = useNarrowViewport();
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
    if (request.current?.link !== link.id) request.current = { link: link.id, id: newRequestId() };
    setError("");
    try {
      await unlinkLink.mutateAsync({ link, requestId: request.current.id, signal: bounded(signal) });
      request.current = undefined;
      toast.done(`Unlinked from ${link.controlTitle}. The earlier link stays in this policy's history.`);
    } catch (failure) {
      if (!signal.aborted && !links.rejectScope(failure)) setError("Could not unlink the control. Try again.");
    }
  }

  const control = (link: PolicyControlLink) => (
    <VStack gap={1}>
      <Link href={controlHref(link)} hasUnderline>{link.controlTitle}</Link>
      <RequirementCodes requirements={link.requirements} />
    </VStack>
  );
  const linked = (link: PolicyControlLink) => (
    <HStack gap={1} wrap="wrap" vAlign="center">
      <Text as="span" type="supporting"><DateText value={link.linkedAt} /> by</Text>
      <MemberPerson person={link.linkedBy} memberId={link.linkedByMemberId} />
      <Text as="span" type="supporting">at revision {link.policyRevision}</Text>
    </HStack>
  );
  const menu = (link: PolicyControlLink) => (
    <MoreMenu label={`More actions for ${link.controlTitle}`}
      items={[{ label: "Unlink", variant: "destructive", isDisabled: !canWrite || busy, onClick: () => void unlink(link) }]} />
  );
  const columns: TableColumn<PolicyControlLink>[] = narrow ? [
    { key: "control", header: "Control", width: proportional(1), renderCell: (link) => (
      <HStack gap={2} justify="between" vAlign="start"><VStack gap={1}>{control(link)}{linked(link)}</VStack>{menu(link)}</HStack>
    ) },
  ] : [
    { key: "control", header: "Control", width: proportional(2, { minWidth: 220 }), renderCell: control },
    { key: "linked", header: "Linked", width: proportional(1, { minWidth: 200 }), renderCell: linked },
    { key: "actions", header: "Actions", width: pixel(80), renderCell: menu },
  ];

  return (
    <VStack as="section" aria-labelledby="policy-controls-heading" gap={3}>
      <HStack gap={3} wrap="wrap" justify="between" vAlign="center">
        <Heading level={3} id="policy-controls-heading">Controls this policy supports</Heading>
        <Button label="Link controls" variant="secondary" isDisabled={!canWrite || retired || !links.data}
          onClick={() => setLinking(true)} />
      </HStack>
      {links.status === "loading" && !links.data && (
        <VStack gap={2} aria-busy="true">
          <VisuallyHidden role="status">Loading linked controls</VisuallyHidden>
          <Skeleton width="100%" height="var(--spacing-12)" radius={1} />
        </VStack>
      )}
      {error && <Banner status="error" role="alert" title={error} />}
      {links.status === "error" && (
        <Banner status="error" role="alert" title="Could not load the linked controls."
          endContent={<Button label="Retry" variant="secondary" onClick={links.refetch} />} />
      )}
      {links.data && current.length === 0 && (
        <EmptyState title="Not linked to a control" headingLevel={4} isCompact
          description={retired ? "This policy is retired." : "Link the controls this policy supports. It then counts for the requirements they are mapped to."} />
      )}
      {current.length > 0 && (
        <Panel layout="flush">
          <Table aria-label="Linked controls" data={current} idKey="id" density="compact" emptyState={false} columns={columns} />
        </Panel>
      )}
      {ended.length > 0 && (
        <VStack as="section" aria-labelledby="policy-controls-ended-heading" gap={2}>
          <Heading level={4} id="policy-controls-ended-heading">Earlier links</Heading>
          <Panel as="ul" layout="rows">
            {ended.map((link) => (
              <li key={link.id}>
                <VStack gap={1}>
                  <Text as="span" dir="auto">{link.controlTitle}</Text>
                  <HStack gap={1} wrap="wrap" vAlign="center">
                    <Text as="span" type="supporting" color="secondary">
                      Linked <DateText value={link.linkedAt} />, unlinked {link.unlinkedAt && <DateText value={link.unlinkedAt} />} by
                    </Text>
                    <MemberPerson person={link.unlinkedBy} memberId={link.unlinkedByMemberId ?? ""} />
                  </HStack>
                </VStack>
              </li>
            ))}
          </Panel>
        </VStack>
      )}
      <LinkControlsDrawer access={access} isOpen={linking}
        start={{ policyId: policy.id, controls: [], linked: new Set(current.map((link) => link.controlId)) }}
        onClose={() => setLinking(false)} onScopeFailure={links.rejectScope}
        onLinked={(created) => {
          setLinking(false);
          toast.done(created.length === 1 ? `Linked to ${created[0]?.controlTitle ?? "the control"}.` : `Linked to ${created.length} controls.`);
        }} />
    </VStack>
  );
}
