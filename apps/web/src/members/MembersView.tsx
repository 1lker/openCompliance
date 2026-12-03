import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddMemberDialog from "./AddMemberDialog";
import ChangeRoleDialog from "./ChangeRoleDialog";
import MemberTable, { type MemberAction } from "./MemberTable";
import OneTimeCodeDialog from "./OneTimeCodeDialog";
import type { MemberChange, MemberRole, MemberRow, OneTimeCode } from "./transport";
import { isFailure, useMembers, type MutationFailure } from "./useMembers";
import "./members.css";

export const ADD_MEMBER_BUTTON_ID = "add-member";

type Task =
  | { kind: "role"; member: MemberRow & { role: MemberRole } }
  | { kind: "deactivate"; member: MemberRow }
  | { kind: "code"; member: MemberRow; code: OneTimeCode };

export default function MembersView({ access, addRequest, onAccessChange }: {
  access: WorkspaceAccess;
  addRequest: number;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useMembers(access, onAccessChange);
  const [adding, setAdding] = useState(false);
  const [task, setTask] = useState<Task>();
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const seenRequest = useRef(addRequest);

  useEffect(() => {
    if (addRequest === seenRequest.current) return;
    seenRequest.current = addRequest;
    setError("");
    setAdding(true);
  }, [addRequest]);

  function settle(result: MemberChange | MutationFailure, done: string, member: MemberRow) {
    if (isFailure(result)) {
      setError(result.message);
      return false;
    }
    setError("");
    setNotice(done);
    if (member.memberId === access.memberId) onAccessChange();
    return true;
  }

  function act(member: MemberRow, action: MemberAction) {
    setError("");
    setNotice("");
    if (action === "role" && member.role) setTask({ kind: "role", member: { ...member, role: member.role } });
    else if (action === "deactivate") setTask({ kind: "deactivate", member });
    else if (action === "code") void reissue(member);
  }

  async function reissue(member: MemberRow) {
    const result = await vm.reissue(member.memberId);
    if (!isFailure(result) && result.accessCode) setTask({ kind: "code", member: result.member, code: result.accessCode });
    else if (isFailure(result)) setError(result.message);
  }

  if (vm.status === "unavailable") {
    return <EmptyState title="Members unavailable" headingLevel={2}
      description="Could not confirm operator access to this workspace."
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!vm.directory && vm.status === "loading") return <WorkspacePending view="members" />;
  if (!vm.directory) {
    return <Banner status="error" role="alert" title="Could not load members" endContent={<Button label="Retry" onClick={vm.retry} />} />;
  }
  const { directory } = vm;
  const name = (member: MemberRow) => member.displayName ?? member.memberId;

  return (
    <VStack gap={4}>
      {notice && <Text as="p" role="status">{notice}</Text>}
      {error && !adding && task?.kind !== "role" && <Banner status="error" role="alert" title={error} />}
      {vm.status === "error" && (
        <Banner status="warning" role="status" title="Could not refresh members. Showing the last loaded list."
          endContent={<Button label="Retry" onClick={vm.retry} />} />
      )}
      {directory.members.length ? (
        <VStack as="section" aria-label="Workspace members" gap={3}>
          <MemberTable members={directory.members} method={directory.signInMethod} selfId={access.memberId}
            isDisabled={vm.busy} onAction={act} />
          {vm.paging === "error" && <Text as="p" role="alert">Could not load more members.</Text>}
          {directory.nextAfter && (
            <VStack hAlign="start">
              <Button label={vm.paging === "error" ? "Retry loading more members" : "Load more members"} variant="secondary"
                isLoading={vm.paging === "loading"} style={{ minHeight: "var(--spacing-11)" }} onClick={vm.loadMore} />
            </VStack>
          )}
        </VStack>
      ) : (
        <EmptyState title="No members yet" headingLevel={2}
          description="Add the people who operate, review, test or take part in this workspace." />
      )}

      <AddMemberDialog isOpen={adding} method={directory.signInMethod} busy={vm.busy} error={adding ? error : ""}
        onClose={() => { setAdding(false); setError(""); document.getElementById(ADD_MEMBER_BUTTON_ID)?.focus(); }}
        onSubmit={(input) => void vm.add(input).then((result) => {
          if (isFailure(result)) { setError(result.message); return; }
          setAdding(false);
          setNotice(`${result.member.displayName ?? result.member.memberId} was added.`);
          if (result.accessCode) setTask({ kind: "code", member: result.member, code: result.accessCode });
          else document.getElementById(ADD_MEMBER_BUTTON_ID)?.focus();
        })} />

      {task?.kind === "role" && (
        <ChangeRoleDialog member={task.member} busy={vm.busy} error={error}
          onClose={() => { setTask(undefined); setError(""); }}
          onSubmit={(role) => void vm.changeRole(task.member.memberId, role).then((result) => {
            if (settle(result, `${name(task.member)} is now ${role === "operator" ? "an" : "a"} ${role}.`, task.member)) setTask(undefined);
          })} />
      )}
      {task?.kind === "deactivate" && (
        <AlertDialog isOpen onOpenChange={(open) => { if (!open && !vm.busy) setTask(undefined); }}
          title={`Deactivate ${name(task.member)}?`}
          description={`${name(task.member)} is signed out now. Their sign-in code, linked identity, review grants, audit engagement access and assignments end. Records they made stay attributed to ${task.member.memberId}.`}
          actionLabel="Deactivate member" isActionLoading={vm.busy}
          onAction={() => void vm.deactivate(task.member.memberId).then((result) => {
            settle(result, `${name(task.member)} was deactivated.`, task.member);
            setTask(undefined);
          })} />
      )}
      {task?.kind === "code" && (
        <OneTimeCodeDialog member={task.member} code={task.code} onClose={() => setTask(undefined)} />
      )}
    </VStack>
  );
}
