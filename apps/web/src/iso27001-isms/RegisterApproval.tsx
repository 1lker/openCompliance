import { formatCount, translate } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { isTransientFailure } from "../data/queryClient";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { REGISTER_PAGE_SIZE, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, InlineFacts, ListRow, PageFailure, RecordPages, Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { reachesSection } from "../workspace-session/capabilities";
import { registers, type Kind } from "./registerApi";
import {
  approvalKey,
  approveRegister,
  changesKey,
  downloadRegister,
  registerApproval,
  registerChanges,
  type RegisterApproval,
  type RegisterApprovalState,
  type RegisterChange,
  type RegisterFormat,
} from "./registerApprovalApi";
import { IndependentApproverRequiredError } from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { saveBlob } from "../shared/download";

type Options = {
  access: WorkspaceAccess;
  kind: Kind;
  /** The register's records have loaded: its approval is read after them. */
  isReady: boolean;
  onOpenRecord: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * A register's approval as a whole: the `Approve register` action, the download menu and the one status line
 * (with its approve dialog and the changes peek) that the register region places in its heading row and under
 * its filters.
 */
export function useRegisterApproval({ access, kind, isReady, onOpenRecord, onAccessChange }: Options): {
  action: ReactNode;
  menu: ReactNode;
  status: ReactNode;
} {
  const { t } = useTranslation("incidents-actions-registers");
  const query = useQuery({ ...registerApproval(access, kind), enabled: isReady });
  const [approving, setApproving] = useState(false);
  const [showingChanges, setShowingChanges] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const incompletePdf = useIncompletePdf();
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const toast = useActionToast();
  // A read that failed on the way keeps the approval read last under a refresh failure; any other failure withdraws it.
  const retain = Boolean(query.data) && isTransientFailure(query.error);
  const failed = query.isError && !retain;
  const data = failed ? undefined : query.data;
  const approval = data?.approval ?? null;
  const canApprove = reachesSection(access, "approveIsmsRegister");

  async function download(format: RegisterFormat, approvalId: string | null, allowMissingCharacters = false) {
    if (downloading) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setDownloading(true);
    try {
      const file = await downloadRegister(access, kind, format, approvalId, current.signal, allowMissingCharacters);
      if (current.signal.aborted) return;
      saveBlob(file.blob, file.filename);
      toast.done(t("downloaded", { filename: file.filename }));
    } catch (failure: unknown) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (!incompletePdf.offer(failure, () => void download(format, approvalId, true))) {
        toast.failed(t("couldNotDownloadTheRegisterTryAgain"));
      }
    } finally {
      if (controller.current === current) {
        controller.current = null;
        setDownloading(false);
      }
    }
  }

  const action = data && canApprove && data.state !== "unchanged" && data.recordCount > 0 ? (
    <Button label={t("approveRegister")} variant="secondary" onClick={() => setApproving(true)} />
  ) : null;

  const formats: [RegisterFormat, string][] = [["pdf", t("pdf")], ["docx", t("docx")]];
  const canDownload = reachesSection(access, "manageIsmsRegisters");
  const items = !data || !canDownload ? [] : data.state === "changed_since_approval" && approval ? [
    ...formats.map(([format, name]) => ({ label: t("downloadApproved", { name }), onClick: () => void download(format, approval.id) })),
    ...formats.map(([format, name]) => ({ label: t("downloadCurrent", { name }), onClick: () => void download(format, null) })),
  ] : approval || data.recordCount > 0 ? formats.map(([format, name]) => ({
    label: t("downloadFormat", { name }), onClick: () => void download(format, approval?.id ?? null),
  })) : [];
  const menu = items.length ? (
    <MoreMenu label={t("downloadRegister", { value: registers[kind].label })} alignment="end"
      items={items.map(item => ({ ...item, isDisabled: downloading }))} />
  ) : null;

  const line = failed ? (
    <PageFailure kind="load" title={t("couldNotLoadTheRegisterSApproval")} isRetrying={query.isRefetching}
      onRetry={() => void query.refetch()} />
  ) : !data || (!approval && !data.recordCount) ? null : !approval ? (
    <RegisterLifecycle kind="register_approval" state="not_approved" />
  ) : (
    <InlineFacts aria-label={t("registerApproval")}>
      <RegisterLifecycle kind="register_approval" state={data.state === "unchanged" ? "approved" : "changed"} />
      <Text><Trans ns="incidents-actions-registers" i18nKey="approved" components={{ date: <DateText value={approval.approvedAt} /> }} /></Text>
      <Person person={approval.approvedBy} inline />
      {approval.singleOperator && <Text type="supporting" color="secondary">{translate("withoutApprover")}</Text>}
      {data.changeCount > 0 && (
        <TextLink onClick={() => setShowingChanges(true)}>
          {t("viewChange", { count: data.changeCount, changeCount: formatCount(data.changeCount) })}
        </TextLink>
      )}
    </InlineFacts>
  );

  const status = (
    <>
      {retain && (
        <PageFailure kind="refresh" title={t("couldNotRefreshTheRegisterSApproval")} loadedAt={query.dataUpdatedAt}
          isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {line}
      {incompletePdf.dialog}
      {approving && data && (
        <ApproveDialog access={access} kind={kind} state={data} onAccessChange={onAccessChange}
          onClose={() => setApproving(false)} />
      )}
      {approval && data && (
        <InfoDrawer isOpen={showingChanges && data.changeCount > 0} title={t("changesSinceApproval")}
          subtitle={registers[kind].label} onClose={() => setShowingChanges(false)}>
          <PeekBlock title={t("approval")}>
            <ApprovedBy approval={approval} withTime />
          </PeekBlock>
          {showingChanges && (
            <PeekBlock title={t("activityChanges")}>
              <ChangePages access={access} kind={kind} onOpen={id => {
                setShowingChanges(false);
                onOpenRecord(id);
              }} />
            </PeekBlock>
          )}
        </InfoDrawer>
      )}
    </>
  );

  return { action, menu, status };
}

/** Who approved the register and when, with the single-operator mark when no independent approver signed it off. */
function ApprovedBy({ approval, withTime }: { approval: RegisterApproval; withTime?: boolean }) {
  return (
    <InlineFacts>
      {withTime ? <Text><Trans ns="incidents-actions-registers" i18nKey="approved" components={{ date: <DateText value={approval.approvedAt} withTime /> }} /></Text>
        : <DateText value={approval.approvedAt} />}
      <Person person={approval.approvedBy} inline />
      {approval.singleOperator && <Text type="supporting" color="secondary">{translate("withoutApprover")}</Text>}
    </InlineFacts>
  );
}

/** The changes since the approval, one page at a time, in record order. */
function ChangePages({ access, kind, onOpen }: { access: WorkspaceAccess; kind: Kind; onOpen: (id: string) => void }) {
  const { t } = useTranslation("incidents-actions-registers");
  const read = useCallback((after: string | null, signal: AbortSignal) => registerChanges(access, kind, after, signal),
    [access, kind]);
  const list = usePagedRecordsQuery(changesKey(access, kind), read, undefined, { numbered: true, serverOrder: true });
  const changes = list.page?.items ?? [];
  return (
    <>
      {list.status === "loading" && !list.page && <RegionSkeleton label={t("loadingChanges")} rows={2} />}
      {list.status === "error" && (
        <PageFailure kind="load" title={t("couldNotLoadTheChanges")} isRetrying={list.busy} onRetry={() => list.load()} />
      )}
      {changes.length > 0 && (
        <Rows aria-label={t("changesSinceApproval")}>
          {changes.map(change => (
            <ListRow key={change.id} title={change.title} meta={describe(change, kind)}
              onActivate={() => onOpen(change.recordId)} />
          ))}
        </Rows>
      )}
      <RecordPages label={t("changePages")} page={list.pageNumber} hasMore={list.hasNext} pageSize={REGISTER_PAGE_SIZE}
        itemCount={changes.length} isDisabled={list.busy} onChange={list.goTo}
        failure={list.pageFailed
          ? { title: t("couldNotLoadMoreChanges"), onRetry: list.retryPage, isRetrying: list.busy }
          : undefined} />
    </>
  );
}

const fieldNames = (kind: Kind): Record<RegisterChange["fields"][number], string> => ({
  title: registers[kind].title,
  details: registers[kind].details,
  response: registers[kind].response,
  owner: translate("owner"),
  status: translate("status"),
  review_on: translate("nextReview"),
  controls: translate("linkedControls"),
});

function describe(change: RegisterChange, kind: Kind) {
  if (change.change === "added") return translate("addedStatus");
  if (change.change === "retired") return translate("retiredStatus");
  const names = fieldNames(kind);
  return translate("edited", { value: change.fields.map(field => names[field]).join(", ") });
}

function ApproveDialog({ access, kind, state: current, onClose, onAccessChange }: {
  access: WorkspaceAccess;
  kind: Kind;
  state: RegisterApprovalState;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // The page reads the register again while the dialog is open; the approval stays on the records it was opened with.
  const [state] = useState(current);
  const [stale, setStale] = useState(false);
  const [note, setNote] = useState("");
  const [singleOperator, setSingleOperator] = useState(false);
  const [needsSingleOperator, setNeedsSingleOperator] = useState(false);
  const [error, setError] = useState("");
  const request = useRef(createRequestId("isms-register-approve"));
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const client = useQueryClient();
  const toast = useActionToast();
  const trimmed = trimProgramText(note);
  const tooLong = codePointLength(trimmed) > TEXT_MAX;
  const mutation = useMutation({
    mutationFn: () => {
      const active = new AbortController();
      controller.current = active;
      return approveRegister(access, kind, state.currentDigest, trimmed, singleOperator && (state.editedByYou || needsSingleOperator), request.current,
        active.signal);
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: approvalKey(access, kind) });
      if (controller.current?.signal.aborted) return;
      toast.done(t("registerApproved"));
      onClose();
    },
    onError: failure => {
      if (controller.current?.signal.aborted) return;
      if (failure instanceof IndependentApproverRequiredError) {
        request.current = createRequestId("isms-register-approve");
        setNeedsSingleOperator(true);
        setError(t("youWroteOrEditedARecordOfThis"));
        return;
      }
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      request.current = createRequestId("isms-register-approve");
      if (code === "revision_changed") {
        void client.invalidateQueries({ queryKey: approvalKey(access, kind) });
        setStale(true);
        setError(t("shell-home:savedChanges.decideAgain"));
      } else if (code === "isms_register_empty") {
        setError(t("addARecordBeforeApprovingTheRegister"));
      } else {
        setError(t("couldNotApproveTheRegisterTryAgain"));
      }
    },
  });
  const records = t("recordCount", { count: state.recordCount, recordCount: formatCount(state.recordCount) });

  return (
    <FormDialog cancelLabel={t("cancel")} title={t("approveRegister")} subtitle={registers[kind].label} isOpen onClose={onClose}
      onSubmit={() => { if (!mutation.isPending && !stale && !tooLong) mutation.mutate(); }}
      submitLabel={t("approveRegister")} isSubmitting={mutation.isPending} isSubmitDisabled={stale} error={error || undefined}
      disabledReason={tooLong ? t("keepTheApprovalNoteWithinCharacters", { limit: formatCount(TEXT_MAX) }) : undefined}>
      <Text>{t("approvalRecordsYourNameAndTheDate", { records })}</Text>
      {state.approval && (
        <Facts placement="stack">
          <MetadataListItem label={t("lastApproved")}>
            <ApprovedBy approval={state.approval} />
          </MetadataListItem>
          <MetadataListItem label={t("changesSince")}>
            <Text hasTabularNumbers>{formatCount(state.changeCount)}</Text>
          </MetadataListItem>
        </Facts>
      )}
      <TextArea label={t("approvalNote")} value={note} isOptional rows={2} maxLength={TEXT_MAX}
        isDisabled={mutation.isPending}
        onChange={value => {
          setNote(value);
          request.current = createRequestId("isms-register-approve");
          setError("");
        }}
        status={tooLong ? { type: "error", message: t("keepTheNoteWithinCharacters", { limit: formatCount(TEXT_MAX) }) } : undefined} />
      {(state.editedByYou || needsSingleOperator) && (
        <CheckboxInput
          label={t("approveWithoutAnIndependentApprover")}
          description={t("recordASingleOperatorApprovalBecauseYou")}
          value={singleOperator}
          onChange={checked => {
            setSingleOperator(checked);
            request.current = createRequestId("isms-register-approve");
            setError("");
          }}
          isDisabled={mutation.isPending} />
      )}
    </FormDialog>
  );
}
