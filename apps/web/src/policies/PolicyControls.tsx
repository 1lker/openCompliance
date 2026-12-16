import { Trans, useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { ApiError as SessionApiError, WorkspaceAccess } from "../api";
import ControlPeekById from "../controls/ControlPeekById";
import { controlHref } from "../controls/links";
import { ControlScopeError } from "../controls/transport";
import { personInSentence } from "../program-scope/ScopeRecords";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, EmptyState, InlineFacts, ListRow, PageFailure, Region, Rows } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import LinkControlsDrawer from "./LinkControlsDrawer";
import { listPolicyControls, restorePolicyControl, unlinkPolicyControl, type PolicyControlLink } from "./linksTransport";
import { invalidateLinkReads, policyLinkKeys, useLinkQuery } from "./queries";
import { RequirementCodes } from "./RequiredPolicies";
import type { Policy } from "./transport";

/** The controls a policy supports, with the requirements each is mapped to, and the links that were ended. */
export default function PolicyControls({ access, policy, canWrite, canManage = true, onAccessError, onAccessChange }: {
  access: WorkspaceAccess;
  policy: Policy;
  canWrite: boolean;
  canManage?: boolean;
  onAccessError?: (failure: unknown) => void;
  onAccessChange?: (error?: SessionApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const narrow = useIsNarrow();
  const queryClient = useQueryClient();
  const links = useLinkQuery(
    policyLinkKeys.policyControls(access, policy.id),
    (signal) => listPolicyControls(access, policy.id, signal),
    onAccessError,
  );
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
      toast.done(t("policies.linkRestored", { title: link.controlTitle }));
    } catch (failure) {
      if (signal.aborted || links.rejectScope(failure)) return;
      const refusal = restoreRefusal(failure, link);
      if (refusal) {
        void invalidateLinkReads(queryClient, access, policy.id, [link]);
        toast.failed(refusal);
      } else {
        toast.failed(t("policies.restoreFailed", { title: link.controlTitle }), { retry: () => void restore(link, unlinkRequestId) });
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
        toast.done(t("policies.unlinkedFrom", { title: link.controlTitle }));
      } else {
        toast.done(t("policies.unlinkedFrom", { title: link.controlTitle }), { undo: () => void restore(link, unlinkRequestId) });
      }
    } catch (failure) {
      if (signal.aborted) return;
      if (links.rejectScope(failure)) {
        if (fromConfirm) setConfirmUnlink(null);
        return;
      }
      const message = t("policies.couldNotUnlinkTheControlTryAgain");
      if (fromConfirm) setConfirmError(message);
      else setError(message);
    }
  }

  const canOpenControls = !lacksViewCapability(access, "controls");
  const menu = (link: PolicyControlLink) => (
    <MoreMenu label={t("policies.actionsFor", { title: link.controlTitle })}
      items={[{
        label: t("policies.unlink"),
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

  return (
    <Region
      title={t("policies.controlsThisPolicySupports")}
      actions={
        canManage ? (
          <Button label={t("policies.linkControls")} variant="secondary" isDisabled={!canWrite || retired || !links.data || busy}
            onClick={() => setLinking(true)} />
        ) : undefined
      }
    >
      <ContentStack>
        {links.status === "loading" && !links.data && (
          <RegionSkeleton label={t("policies.loadingLinkedControls")} rows={2} />
        )}
        {error && <Banner status="error" role="alert" title={error} />}
        {links.status === "error" && (
          <PageFailure
            kind="load"
            title={t("policies.couldNotLoadTheLinkedControls")}
            onRetry={links.refetch}
          />
        )}
        {links.data && current.length === 0 && (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={
              retired
                ? t("policies.thisPolicyIsRetired")
                : canManage
                  ? t("policies.linkControlsHint")
                  : t("policies.noControlsAreLinkedToThisPolicyYet")
            }
          >
            {t("policies.notLinkedToAControl")}
          </EmptyState>
        )}
        {current.length > 0 && (
          <OriginScope origin={canOpenControls ? policy.title : undefined}>
            <Rows aria-label={t("policies.linkedControls")}>
              {current.map((link) => (
                <ListRow
                  key={link.id}
                  title={link.controlTitle}
                  href={canOpenControls ? controlHref(link.controlId) : undefined}
                  onActivate={canOpenControls && !narrow ? () => setPeekControlId(link.controlId) : undefined}
                  isCurrent={peekControlId === link.controlId}
                  body={(
                    <>
                      <InlineFacts
                        items={[
                          <Trans key="linked" ns="policies-risks-checks" i18nKey="policies.linkedBy" components={{
                            date: <DateText value={link.linkedAt} />,
                            person: <bdi>{personInSentence(link.linkedBy)}</bdi>,
                          }} />,
                          t("policies.atRevision", { value: formatInlineCount(link.policyRevision) }),
                        ]}
                      />
                      <RequirementCodes requirements={link.requirements} />
                    </>
                  )}
                  menu={canManage ? menu(link) : undefined}
                />
              ))}
            </Rows>
          </OriginScope>
        )}
        {ended.length > 0 && (
          <Region title={t("policies.earlierLinks")} headingId="policy-controls-ended-heading" level={3}>
            <Rows aria-labelledby="policy-controls-ended-heading">
              {ended.map((link) => (
                <ListRow
                  key={link.id}
                  title={link.controlTitle}
                  body={(
                    <InlineFacts
                      items={[
                        <Trans key="linked" ns="policies-risks-checks" i18nKey="policies.linkedOn"
                          components={{ date: <DateText value={link.linkedAt} /> }} />,
                        link.unlinkedAt && (
                          <Trans key="unlinked" ns="policies-risks-checks"
                            i18nKey={link.unlinkedBy ? "policies.unlinkedBy" : "policies.unlinkedOn"}
                            components={{
                              date: <DateText value={link.unlinkedAt} />,
                              person: <bdi>{link.unlinkedBy && personInSentence(link.unlinkedBy)}</bdi>,
                            }} />
                        ),
                      ]}
                    />
                  )}
                />
              ))}
            </Rows>
          </Region>
        )}
      </ContentStack>
      <OverlayPresence value={!narrow && canOpenControls && peekControlId ? peekControlId : null}>
        {(activeControlId) => (
          <ControlPeekById
            access={access}
            controlId={activeControlId}
            originLabel={policy.title}
            focusKey={activeControlId}
            hasNavigation={current.length > 1}
            onPrevious={previousControlId ? () => setPeekControlId(previousControlId) : undefined}
            onNext={nextControlId ? () => setPeekControlId(nextControlId) : undefined}
            onClose={() => setPeekControlId(null)}
            onAccessChange={(failure) => {
              onAccessError?.(failure ?? new ControlScopeError());
              onAccessChange?.(failure);
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={canManage && linking}>
        <LinkControlsDrawer access={access} isOpen
          start={{ policyId: policy.id, controls: [], linked: new Set(current.map((link) => link.controlId)) }}
          onClose={() => setLinking(false)} onScopeFailure={links.rejectScope}
          onLinked={(created) => {
            setLinking(false);
            toast.done(t("policies.linkedToControls", {
              count: created.length, value: formatInlineCount(created.length), control: created[0]?.controlTitle ?? t("policies.theControl"),
            }));
          }} />
      </OverlayPresence>
      <OverlayPresence value={confirmUnlink}>
        {(activeLink) => (
          <ConfirmDialog
            isOpen
            title={t("policies.confirmUnlink", { title: activeLink.controlTitle })}
            description={t("policies.cannotRestoreRetired")}
            actionLabel={t("policies.unlink")}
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
  if (failure.status === 409 && failure.code === "policy_retired") return translate("policies.cannotLinkRetired");
  if (failure.status === 409 && failure.code === "policy_control_already_linked") return translate("policies.alreadyLinkedTo", { title: link.controlTitle });
  if (failure.status === 404) return translate("policies.noLongerAvailableNamed", { title: link.controlTitle });
  return undefined;
}
