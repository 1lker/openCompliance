import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, InlineFacts, ListRow, PageFailure, Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import { registers, type Kind } from "./registerApi";
import {
  approvalKey,
  approveRegister,
  downloadRegister,
  registerApproval,
  type RegisterApprovalState,
  type RegisterChange,
  type RegisterFormat,
} from "./registerApprovalApi";
import { triggerFileDownload } from "./transport";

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
  const query = useQuery({ ...registerApproval(access, kind), enabled: isReady });
  const [approving, setApproving] = useState(false);
  const [showingChanges, setShowingChanges] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const toast = useActionToast();
  const data = query.data;
  const approval = data?.approval ?? null;
  const canApprove = reachesSection(access, "approveIsmsRegister");

  async function download(format: RegisterFormat, approvalId: string | null) {
    if (downloading) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setDownloading(true);
    try {
      const file = await downloadRegister(access, kind, format, approvalId, current.signal);
      if (current.signal.aborted) return;
      triggerFileDownload(file.blob, file.filename);
      toast.done("Downloaded " + file.filename);
    } catch (failure: unknown) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      toast.failed("Could not download the register. Try again.");
    } finally {
      if (controller.current === current) {
        controller.current = null;
        setDownloading(false);
      }
    }
  }

  const action = data && canApprove && data.state !== "unchanged" && data.recordCount > 0 ? (
    <Button label="Approve register" variant="secondary" onClick={() => setApproving(true)} />
  ) : null;

  const formats: [RegisterFormat, string][] = [["pdf", "PDF"], ["docx", "DOCX"]];
  const items = !data ? [] : data.state === "changed_since_approval" && approval ? [
    ...formats.map(([format, name]) => ({ label: "Download approved " + name, onClick: () => void download(format, approval.id) })),
    ...formats.map(([format, name]) => ({ label: "Download current " + name, onClick: () => void download(format, null) })),
  ] : approval || data.recordCount > 0 ? formats.map(([format, name]) => ({
    label: "Download " + name, onClick: () => void download(format, approval?.id ?? null),
  })) : [];
  const menu = items.length ? (
    <MoreMenu label={"Download " + registers[kind].label} alignment="end"
      icon={downloading ? <Spinner size="sm" aria-label="Downloading" /> : undefined}
      items={items.map(item => ({ ...item, isDisabled: downloading }))} />
  ) : null;

  const line = query.isError && !data ? (
    <PageFailure kind="load" title="Could not load the register's approval" onRetry={() => void query.refetch()} />
  ) : !data || (!approval && !data.recordCount) ? null : !approval ? (
    <LifecycleText kind="register_approval" state="not_approved" />
  ) : (
    <InlineFacts aria-label="Register approval">
      <LifecycleText kind="register_approval" state={data.state === "unchanged" ? "approved" : "changed"} />
      <Text>Approved <DateText value={approval.approvedAt} /></Text>
      <Person person={approval.approvedBy} inline />
      {data.changes.length > 0 && (
        <Link onClick={() => setShowingChanges(true)} hasUnderline>
          {data.changes.length === 1 ? "View 1 change" : "View " + data.changes.length + " changes"}
        </Link>
      )}
    </InlineFacts>
  );

  const status = (
    <>
      {line}
      {approving && data && (
        <ApproveDialog access={access} kind={kind} state={data} onAccessChange={onAccessChange}
          onClose={() => setApproving(false)} />
      )}
      {approval && data && (
        <InfoDrawer isOpen={showingChanges && data.changes.length > 0} title="Changes since approval"
          subtitle={registers[kind].label} onClose={() => setShowingChanges(false)}>
          <InlineFacts>
            <Text>Approved <DateText value={approval.approvedAt} withTime /></Text>
            <Person person={approval.approvedBy} inline />
          </InlineFacts>
          <Rows aria-label="Changes since approval">
            {data.changes.map(change => (
              <ListRow key={change.recordId} title={change.title} meta={describe(change, kind)}
                onActivate={() => {
                  setShowingChanges(false);
                  onOpenRecord(change.recordId);
                }} />
            ))}
          </Rows>
        </InfoDrawer>
      )}
    </>
  );

  return { action, menu, status };
}

const fieldNames = (kind: Kind): Record<RegisterChange["fields"][number], string> => ({
  title: registers[kind].title,
  details: registers[kind].details,
  response: registers[kind].response,
  owner: "Owner",
  status: "Status",
  review_on: "Next review",
  controls: "Linked controls",
});

function describe(change: RegisterChange, kind: Kind) {
  if (change.change === "added") return "Added";
  if (change.change === "retired") return "Retired";
  const names = fieldNames(kind);
  return "Edited · " + change.fields.map(field => names[field]).join(", ");
}

function ApproveDialog({ access, kind, state, onClose, onAccessChange }: {
  access: WorkspaceAccess;
  kind: Kind;
  state: RegisterApprovalState;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [note, setNote] = useState("");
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
      const current = new AbortController();
      controller.current = current;
      return approveRegister(access, kind, state.currentDigest, trimmed, request.current, current.signal);
    },
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: approvalKey(access, kind) });
      if (controller.current?.signal.aborted) return;
      toast.done("Register approved");
      onClose();
    },
    onError: failure => {
      if (controller.current?.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      request.current = createRequestId("isms-register-approve");
      if (code === "revision_changed") {
        void client.invalidateQueries({ queryKey: approvalKey(access, kind) });
        setError("The register changed since you opened this. Check the changes, then approve again.");
      } else if (code === "isms_register_empty") {
        setError("Add a record before approving the register.");
      } else {
        setError("Could not approve the register. Try again.");
      }
    },
  });
  const records = state.recordCount === 1 ? "1 record" : state.recordCount + " records";

  return (
    <FormDialog title="Approve register" subtitle={registers[kind].label} isOpen onClose={onClose}
      onSubmit={() => { if (!mutation.isPending && !tooLong) mutation.mutate(); }}
      submitLabel="Approve register" isSubmitting={mutation.isPending} error={error || undefined}
      disabledReason={tooLong ? `Keep the approval note within ${TEXT_MAX} characters.` : undefined}>
      <Text>Approval records your name and the date, and keeps a copy of the register&apos;s {records}.</Text>
      {state.approval && (
        <Facts placement="stack">
          <MetadataListItem label="Last approved">
            <InlineFacts>
              <DateText value={state.approval.approvedAt} />
              <Person person={state.approval.approvedBy} inline />
            </InlineFacts>
          </MetadataListItem>
          <MetadataListItem label="Changes since">
            <Text hasTabularNumbers>{state.changes.length}</Text>
          </MetadataListItem>
        </Facts>
      )}
      <TextArea label="Approval note" value={note} isOptional rows={2} maxLength={TEXT_MAX}
        isDisabled={mutation.isPending}
        onChange={value => {
          setNote(value);
          request.current = createRequestId("isms-register-approve");
          setError("");
        }}
        status={tooLong ? { type: "error", message: `Keep the note within ${TEXT_MAX} characters.` } : undefined} />
    </FormDialog>
  );
}
