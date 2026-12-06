import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { ControlApiError, type Control } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { personInSentence, ScopePageActions } from "../program-scope/ScopeRecords";
import { bounded } from "../program-scope/useScopeRecords";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { riskRegisterKeys } from "./queries";
import TreatmentControlForm from "./TreatmentControlForm";
import {
  attachTreatmentControl, listTreatmentControls, unlinkTreatmentControl, type TreatmentLink,
} from "./treatmentControlTransport";
import type { Risk } from "./transport";
import { riskRequestId } from "./useRiskRegister";

export default function TreatmentControls({ access, risk, needsReload, onAccessError, onStaleRisk, onReloadRisk }: {
  access: WorkspaceAccess;
  risk: Risk;
  needsReload: boolean;
  onAccessError: (failure: unknown) => void;
  onStaleRisk: () => void;
  onReloadRisk: (signal: AbortSignal) => Promise<unknown>;
}) {
  const id = risk.id;
  const queryClient = useQueryClient();
  const narrow = useIsNarrow();
  const canManage = meets(access, MANAGE_CONTROL_REQUIRES);
  const queryKey = riskRegisterKeys.treatmentControls(access, id);
  const read = useCallback((before: string | null, signal: AbortSignal) => listTreatmentControls(access, id, before, signal), [access, id]);
  const links = usePagedRecordsQuery(queryKey, read, onAccessError);
  const attach = useMutation({
    mutationFn: ({ control, signal }: { control: Control; signal: AbortSignal }) =>
      attachTreatmentControl(access, risk, control, signal),
    onSuccess: ({ link }) => links.remember(link),
  });
  const unlink = useMutation({
    mutationFn: ({ link, requestId, signal }: { link: TreatmentLink; requestId: string; signal: AbortSignal }) =>
      unlinkTreatmentControl(access, id, link, requestId, signal),
    onSuccess: ({ link }) => links.remember(link),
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
  const cursor = links.page?.nextBefore ?? null;
  const all = links.page?.items ?? [];
  const active = all.filter((link) => link.unlinkedAt === null);
  const ended = all.filter((link) => link.unlinkedAt !== null);

  useLayoutEffect(() => {
    if (hadForm.current && !formOpen) (needsReload ? reloadButton : addButton).current?.focus();
    hadForm.current = formOpen;
  }, [formOpen, needsReload]);

  async function act(run: (signal: AbortSignal) => Promise<unknown>, onFailure: (failure: unknown) => void) {
    const signal = links.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (!signal.aborted && !links.rejectScope(failure)) onFailure(failure);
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
      const result = await attach.mutateAsync({ control, signal: bounded(signal) });
      if (signal.aborted) return;
      setFormOpen(false);
      toast.done(result.status === 200 ? "Treatment control already linked." : "Treatment control linked.");
    }, (failure) => {
      if (failure instanceof ControlApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleRisk();
        setFormOpen(false);
      } else {
        setError("Could not link the treatment control. Try again.");
      }
    });
  }

  function confirmUnlink(link: TreatmentLink) {
    if (!canManage || pending.current) return;
    setUnlinkError("");
    const requestId = unlinkRequests.current.get(link.id) ?? riskRequestId();
    unlinkRequests.current.set(link.id, requestId);
    void act(async (signal) => {
      await unlink.mutateAsync({ link, requestId, signal: bounded(signal) });
      if (signal.aborted) return;
      unlinkRequests.current.delete(link.id);
      setUnlinking(undefined);
      setUnlinkError("");
      toast.done("Treatment control unlinked.");
    }, (failure) => {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (failure instanceof ControlApiError && failure.status === 409 && code === "link_already_ended") {
        unlinkRequests.current.delete(link.id);
        setUnlinking(undefined);
        setUnlinkError("");
        void queryClient.invalidateQueries({ queryKey, exact: true });
        toast.done("Treatment control was already unlinked.");
      } else if (code === "request_id_reused") {
        unlinkRequests.current.delete(link.id);
        setUnlinkError("This request conflicts with an earlier unlink. Try again.");
      } else {
        setUnlinkError("Could not unlink the treatment control. Try again.");
      }
    });
  }

  return (
    <VStack gap={6}>
      <ActionRegion
        title="Treatment controls"
        meta={links.page ? String(active.length) : undefined}
        actions={canManage && !needsReload && links.page ? (
          <Button
            ref={addButton}
            label="Add treatment control"
            variant="secondary"
            width={narrow ? "100%" : undefined}
            isDisabled={loading || busy || formOpen}
            onClick={() => { setError(""); setFormOpen(true); }}
          />
        ) : undefined}
      >
        {needsReload && (
          <Banner status="warning" role="alert" title="The risk revision changed."
            description={error || "Reload the current risk revision, then select a control again."}
            endContent={(
              <Button ref={reloadButton} label="Reload risk revision" variant="secondary" isLoading={busy} isDisabled={loading}
                onClick={() => void act(onReloadRisk, () => setError("Could not load the current risk revision."))} />
            )} />
        )}
        {active.length > 0 ? (
          <List aria-label="Linked treatment controls" hasDividers edge="flush">
            {active.map((link) => (
              <ListItem
                key={link.id}
                label={(
                  <Link href={controlHref(link.controlId, link.controlRevision)} hasUnderline>
                    {link.controlTitle}
                  </Link>
                )}
                description={(
                  <Text type="supporting" color="secondary" className="oc-facts-line">
                    <Fact>Control revision {link.controlRevision}</Fact>
                    <Fact>Risk revision {link.riskRevision}</Fact>
                    <Fact>
                      Linked by {personInSentence(link.linkedBy ?? link.linkedByMemberId)}{" "}
                      <DateText value={link.linkedAt} withTime />
                    </Fact>
                  </Text>
                )}
                endContent={canManage ? (
                  <MoreMenu
                    label={`More actions for ${link.controlTitle}`}
                    isDisabled={busy || formOpen}
                    items={[{
                      label: "Unlink",
                      variant: "destructive",
                      onClick: () => { setUnlinkError(""); setUnlinking(link); },
                    }]}
                  />
                ) : undefined}
              />
            ))}
          </List>
        ) : links.page && (
          <EmptyState isCompact headingLevel={3} title="No treatment controls linked"
            description="Link a control that mitigates or monitors this risk." />
        )}
        <ScopePageActions label="treatment controls" status={links.status} hasOlder={cursor !== null}
          disabled={busy || formOpen} load={() => void links.load(cursor)} />
      </ActionRegion>

      {ended.length > 0 && (
        <>
          <Divider />
          <Region title="Earlier links" level={3} meta={String(ended.length)}>
            <List aria-label="Unlinked treatment controls" hasDividers edge="flush">
              {ended.map((link) => (
                <ListItem
                  key={link.id}
                  label={(
                    <Link href={controlHref(link.controlId, link.controlRevision)} hasUnderline>
                      {link.controlTitle}
                    </Link>
                  )}
                  description={(
                    <Text type="supporting" color="secondary" className="oc-facts-line">
                      <Fact>
                        Linked by {personInSentence(link.linkedBy ?? link.linkedByMemberId)}{" "}
                        <DateText value={link.linkedAt} withTime />
                      </Fact>
                      <Fact>
                        Unlinked by {personInSentence(link.unlinkedBy ?? link.unlinkedByMemberId ?? "")}{" "}
                        {link.unlinkedAt && <DateText value={link.unlinkedAt} withTime />}
                      </Fact>
                    </Text>
                  )}
                />
              ))}
            </List>
          </Region>
        </>
      )}

      {!needsReload && formOpen && (
        <TreatmentControlForm
          access={access}
          riskRevision={risk.revision}
          busy={busy}
          error={error}
          onAccessError={onAccessError}
          save={save}
          cancel={() => setFormOpen(false)}
        />
      )}

      {unlinking && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !busy) { setUnlinking(undefined); setUnlinkError(""); } }}
          title={`Unlink ${unlinking.controlTitle}?`}
          description={[
            unlinkError,
            "The control is removed from this risk's active treatment controls. The link history stays recorded.",
          ].filter(Boolean).join(" ")}
          actionLabel={unlinkError ? "Retry unlink" : "Unlink"}
          cancelLabel="Cancel"
          isActionLoading={busy}
          onAction={() => confirmUnlink(unlinking)}
        />
      )}
    </VStack>
  );
}
