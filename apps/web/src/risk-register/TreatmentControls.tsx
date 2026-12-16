import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import type { Control } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { personInSentence } from "../program-scope/ScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { EmptyState, InlineFact, InlineFacts, PageFailure, RecordPages, Region, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { adjustRiskTreatmentControlCount, riskRegisterKeys } from "./queries";
import TreatmentControlForm from "./TreatmentControlForm";
import {
  attachTreatmentControl, listTreatmentControls, unlinkTreatmentControl, type TreatmentLink,
} from "./treatmentControlTransport";
import type { Risk } from "./transport";

export default function TreatmentControls({
  access,
  risk,
  needsReload,
  onAccessError,
  onStaleRisk,
  onReloadRisk,
  onPeekControl,
}: {
  access: WorkspaceAccess;
  risk: Risk;
  needsReload: boolean;
  onAccessError: (failure: unknown) => void;
  onStaleRisk: () => void;
  onReloadRisk: (signal: AbortSignal) => Promise<unknown>;
  onPeekControl?: (controlId: string, revision?: number) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const id = risk.id;
  const queryClient = useQueryClient();
  const isClosed = Boolean(risk.closure);
  const canManage = meets(access, MANAGE_CONTROL_REQUIRES) && !isClosed;
  const canOpenControls = !lacksViewCapability(access, "controls");
  const queryKey = riskRegisterKeys.treatmentControls(access, id);
  const read = useCallback((before: string | null, signal: AbortSignal) => listTreatmentControls(access, id, before, signal), [access, id]);
  const onNonAuthScopeError = useCallback((failure: unknown) => {
    if (!isAuthError(failure)) onAccessError(failure);
  }, [onAccessError]);
  const links = usePagedRecordsQuery(queryKey, read, onNonAuthScopeError, { numbered: true });
  const attach = useMutation({
    mutationFn: ({ control, signal }: { control: Control; signal: AbortSignal }) =>
      attachTreatmentControl(access, risk, control, signal),
    onSuccess: ({ status, link }) => {
      links.remember(link);
      adjustRiskTreatmentControlCount(queryClient, access, id, status === 201 ? 1 : 0);
    },
  });
  const unlink = useMutation({
    mutationFn: ({ link, requestId, signal }: { link: TreatmentLink; requestId: string; signal: AbortSignal }) =>
      unlinkTreatmentControl(access, id, link, requestId, signal),
    onSuccess: ({ link }, variables) => {
      links.remember(link);
      adjustRiskTreatmentControlCount(
        queryClient,
        access,
        id,
        variables.link.unlinkedAt === null && link.unlinkedAt !== null ? -1 : 0,
      );
    },
  });
  const [formOpen, setFormOpen] = useState(false);
  const [unlinking, setUnlinking] = useState<TreatmentLink>();
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [error, setError] = useState("");
  const [unlinkError, setUnlinkError] = useState("");
  const pending = useRef(false);
  const unlinkRequests = useRef(new Map<string, string>());
  const addButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const loading = links.status === "loading";
  const isPaged = links.pageNumber > 1 || links.hasNext;
  const all = links.page?.items ?? [];
  const active = all.filter((link) => link.unlinkedAt === null);
  const ended = all.filter((link) => link.unlinkedAt !== null);
  // One page holds every link, or the risk says how many of its links are active: the pages mix active and ended links.
  const activeCount = isPaged ? risk.treatmentControlCount : active.length;
  const countOnPage = (count: number) => (isPaged ? t("risks.countOnPage", { value: formatInlineCount(count) }) : formatInlineCount(count));

  const formVisible = canManage && !needsReload && formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useLayoutEffect(() => {
    const wasOpen = hadForm.current;
    hadForm.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : addButton.current));
    }
  }, [formVisible]);

  async function act(run: (signal: AbortSignal) => Promise<unknown>, onFailure: (failure: unknown) => void, forwardAuth = false) {
    const signal = links.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (!signal.aborted) {
        if (forwardAuth && isAuthError(failure)) onAccessError(failure);
        if (!links.rejectScope(failure)) onFailure(failure);
      }
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function save(control: Control) {
    if (!formOpen || needsReload || !links.page) return;
    void act(async (signal) => {
      // The session answers a refused link (through the mutation cache); the open form keeps its choice for a retry.
      const result = await attach.mutateAsync({ control, signal: withRequestTimeout(signal) }).catch((failure: unknown) => {
        if (isAuthError(failure)) return null;
        throw failure;
      });
      if (signal.aborted || result === null) return;
      setFormOpen(false);
      toast.done(result.status === 200 ? t("risks.alreadyLinked") : t("risks.controlLinked"));
    }, (failure) => {
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleRisk();
        setFormOpen(false);
      } else if (failure instanceof ApiError && failure.status === 409 && failure.code === "risk_closed") {
        setError(t("risks.closedBeforeLink"));
      } else if (failure instanceof ApiError && failure.status === 409 && failure.code === "control_retired") {
        setError(t("risks.retiredControl"));
      } else {
        setError(t("risks.linkFailed"));
      }
    });
  }

  function confirmUnlink(link: TreatmentLink) {
    if (!canManage || pending.current) return;
    setUnlinkError("");
    const requestId = unlinkRequests.current.get(link.id) ?? createRequestId();
    unlinkRequests.current.set(link.id, requestId);
    void act(async (signal) => {
      await unlink.mutateAsync({ link, requestId, signal: withRequestTimeout(signal) });
      if (signal.aborted) return;
      unlinkRequests.current.delete(link.id);
      setUnlinking(undefined);
      setUnlinkError("");
      toast.done(t("risks.unlinked"));
    }, (failure) => {
      const code = failure instanceof ApiError ? failure.code : undefined;
      if (failure instanceof ApiError && failure.status === 409 && code === "link_already_ended") {
        unlinkRequests.current.delete(link.id);
        setUnlinking(undefined);
        setUnlinkError("");
        void queryClient.invalidateQueries({ queryKey, exact: true });
        toast.done(t("risks.alreadyUnlinked"));
      } else if (code === "request_id_reused") {
        unlinkRequests.current.delete(link.id);
        setUnlinkError(t("risks.unlinkConflict"));
      } else if (failure instanceof ApiError && failure.status === 409 && code === "risk_closed") {
        setUnlinkError(t("risks.closedBeforeUnlink"));
      } else {
        setUnlinkError(t("risks.unlinkFailed"));
      }
    });
  }

  return (
    <>
      <Region
        title={t("risks.treatmentControls")}
        meta={links.page ? (activeCount === undefined ? countOnPage(active.length) : formatInlineCount(activeCount)) : undefined}
        actions={canManage && !needsReload && links.page ? (
          <Button
            ref={addButton}
            label={t("risks.addControl")}
            variant="ghost"
            isDisabled={loading || busy || formOpen}
            onClick={() => { setError(""); setFormOpen(true); }}
          />
        ) : undefined}
      >
        {needsReload && (
          <Banner status="warning" role="alert" title={t("risks.riskChanged")}
            description={error || t("risks.reloadBeforeLink")}
            endContent={(
              <Button ref={reloadButton} label={t("risks.reloadRevision")} variant="secondary" isLoading={busy} isDisabled={loading}
                onClick={() => void act(onReloadRisk, () => setError(t("risks.currentRiskFailed")), true)} />
            )} />
        )}
        {active.length > 0 ? (
          <Rows aria-label={t("risks.linkedControls")}>
            {active.map((link) => (
              <ListItem
                key={link.id}
                label={canOpenControls ? (
                  <Link
                    href={controlHref(link.controlId, link.controlRevision)}
                    onClick={onPeekControl ? (event) => {
                      if (!isPlainLinkClick(event)) return;
                      event.preventDefault();
                      onPeekControl(link.controlId, link.controlRevision);
                    } : undefined}
                  >
                    {link.controlTitle}
                  </Link>
                ) : link.controlTitle}
                description={(
                  <InlineFacts>
                    <InlineFact>{t("risks.controlRevision", { revision: formatInlineCount(link.controlRevision) })}</InlineFact>
                    <InlineFact>{t("risks.linkedRevision", { revision: formatInlineCount(link.riskRevision) })}</InlineFact>
                    <InlineFact>
                      {t("risks.linkedBy", { person: personInSentence(link.linkedBy ?? link.linkedByMemberId) })}{" "}
                      <DateText value={link.linkedAt} withTime />
                    </InlineFact>
                  </InlineFacts>
                )}
                endContent={canManage ? (
                  <MoreMenu
                    label={t("risks.moreItemActions", { title: link.controlTitle })}
                    isDisabled={busy || formOpen}
                    items={[{
                      label: t("risks.unlink"),
                      variant: "destructive",
                      onClick: () => { setUnlinkError(""); setUnlinking(link); },
                    }]}
                  />
                ) : undefined}
              />
            ))}
          </Rows>
        ) : links.page && (activeCount === 0 ? (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={canManage
              ? t("risks.linkHint")
              : t("risks.noControlsHint")}
          >
            {t("risks.noControls")}
          </EmptyState>
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("risks.findControlsHint")}
          >
            {t("risks.noActiveLinks")}
          </EmptyState>
        ))}
        {ended.length > 0 && (
          <Region title={t("risks.earlierLinks")} level={3} meta={countOnPage(ended.length)}>
            <Rows aria-label={t("risks.unlinkedControls")}>
              {ended.map((link) => (
                <ListItem
                  key={link.id}
                  label={canOpenControls ? (
                    <Link
                      href={controlHref(link.controlId, link.controlRevision)}
                      onClick={onPeekControl ? (event) => {
                        if (!isPlainLinkClick(event)) return;
                        event.preventDefault();
                        onPeekControl(link.controlId, link.controlRevision);
                      } : undefined}
                    >
                      {link.controlTitle}
                    </Link>
                  ) : link.controlTitle}
                  description={(
                    <InlineFacts>
                      <InlineFact>
                        {t("risks.linkedBy", { person: personInSentence(link.linkedBy ?? link.linkedByMemberId) })}{" "}
                        <DateText value={link.linkedAt} withTime />
                      </InlineFact>
                      <InlineFact>
                        {t("risks.unlinkedBy", { person: personInSentence(link.unlinkedBy ?? link.unlinkedByMemberId ?? "") })}{" "}
                        {link.unlinkedAt && <DateText value={link.unlinkedAt} withTime />}
                      </InlineFact>
                    </InlineFacts>
                  )}
                />
              ))}
            </Rows>
          </Region>
        )}
        {links.status === "loading" && <RegionSkeleton label={t("risks.loadingControls")} rows={2} />}
        {links.status === "error" && (
          <PageFailure kind="load" title={t("risks.controlsFailed")} onRetry={() => links.load()}
            isRetrying={links.busy} />
        )}
        <RecordPages label={t("risks.controlPages")} page={links.pageNumber} hasMore={links.hasNext}
          pageSize={REGISTER_PAGE_SIZE} itemCount={all.length}
          isDisabled={busy || formOpen || links.busy} onChange={links.goTo}
          failure={links.pageFailed
            ? { title: t("risks.moreControlsFailed"), onRetry: links.retryPage, isRetrying: links.busy }
            : undefined} />
        <OverlayPresence value={formVisible}>
          <TreatmentControlForm
            access={access}
            riskRevision={risk.revision}
            busy={busy}
            error={error}
            onAccessError={onAccessError}
            save={save}
            cancel={() => setFormOpen(false)}
          />
        </OverlayPresence>
        <OverlayPresence value={canManage ? (unlinking ?? null) : null}>
          {(activeUnlinking) => (
            <ConfirmDialog
              isOpen
              onClose={() => { if (!busy) { setUnlinking(undefined); setUnlinkError(""); } }}
              title={t("risks.unlinkQuestion", { title: activeUnlinking.controlTitle })}
              description={t("risks.unlinkEffect")}
              error={unlinkError || undefined}
              actionLabel={unlinkError ? t("risks.retryUnlink") : t("risks.unlink")}
              cancelLabel={t("risks.cancel")}
              isBusy={busy}
              onConfirm={() => confirmUnlink(activeUnlinking)}
            />
          )}
        </OverlayPresence>
      </Region>
    </>
  );
}
