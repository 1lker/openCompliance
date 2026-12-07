import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Pagination } from "@astryxdesign/core/Pagination";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Page } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { WorkspacePending } from "../WorkspaceFeedback";
import AddMemberDialog from "./AddMemberDialog";
import ChangePresetsDialog from "./ChangePresetsDialog";
import ChangeRoleDialog from "./ChangeRoleDialog";
import { memberInSentence, memberLabel } from "../people/personRecord";
import MemberTable, { type MemberAction } from "./MemberTable";
import OneTimeCodeDialog from "./OneTimeCodeDialog";
import { memberRoles, presetLabels, type MemberPreset, type MemberRole, type MemberRow, type OneTimeCode } from "./transport";
import { isFailure, MEMBER_CHANGED, useMembers, type MutationFailure } from "./useMembers";

export const ADD_MEMBER_BUTTON_ID = "add-member";
const REISSUE_REFUSALS: ReadonlySet<string> = new Set(["sign_in_method_unavailable", "request_id_reused"]);

type Task =
  | { kind: "role"; member: MemberRow & { role: MemberRole } }
  | { kind: "presets"; member: MemberRow }
  | { kind: "deactivate"; member: MemberRow; error?: string }
  | { kind: "code"; member: MemberRow; code: OneTimeCode; returnTo: FocusTarget };

/** Where keyboard focus goes once a dialog closes: a row's action menu, the add button or the page heading. */
type FocusTarget = { kind: "menu"; memberId: string } | { kind: "add" } | { kind: "heading" };

function focusElement(target: FocusTarget) {
  if (target.kind === "add") return document.getElementById(ADD_MEMBER_BUTTON_ID);
  if (target.kind === "menu") {
    const menu = document.querySelector<HTMLElement>(`button[data-member-actions="${CSS.escape(target.memberId)}"]`);
    if (menu) return menu;
  }
  const heading = document.querySelector<HTMLElement>("main h1");
  if (heading && !heading.hasAttribute("tabindex")) heading.tabIndex = -1;
  return heading;
}

/** After a deactivation the row loses its menu, so focus moves to the next row that still has one. */
function nextMenuTarget(members: readonly MemberRow[], memberId: string): FocusTarget {
  const index = members.findIndex((row) => row.memberId === memberId);
  const candidates = [...members.slice(index + 1), ...members.slice(0, Math.max(index, 0)).reverse()];
  const next = candidates.find((row) => row.role !== null);
  return next ? { kind: "menu", memberId: next.memberId } : { kind: "heading" };
}

export default function MembersView({ access, addRequest, onAccessChange }: {
  access: WorkspaceAccess;
  addRequest: number;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useMembers(access, onAccessChange);
  const toast = useActionToast();
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState("");
  const [task, setTask] = useState<Task>();
  const [roleError, setRoleError] = useState("");
  const [focusTarget, setFocusTarget] = useState<FocusTarget>();
  const seenRequest = useRef(addRequest);
  const members = vm.directory?.members;

  useEffect(() => {
    if (addRequest === seenRequest.current) return;
    seenRequest.current = addRequest;
    toast.clearFailures();
    setAddError("");
    setAdding(true);
  }, [addRequest]);

  useEffect(() => {
    if (!focusTarget || task || adding) return;
    focusElement(focusTarget)?.focus();
    setFocusTarget(undefined);
  }, [focusTarget, task, adding, members]);

  function closeTask(target: FocusTarget) {
    setTask(undefined);
    setRoleError("");
    setFocusTarget(target);
  }

  function act(member: MemberRow, action: MemberAction) {
    if (action !== "code") toast.clearFailures();
    if (action === "role" && member.role) setTask({ kind: "role", member: { ...member, role: member.role } });
    else if (action === "presets") setTask({ kind: "presets", member });
    else if (action === "deactivate") setTask({ kind: "deactivate", member });
    else if (action === "code") void reissue(member);
  }

  /**
   * The list has already reloaded; the open dialog closes and an error toast says why the action did not
   * apply. Only an add offers Retry, with the same input: an action on a member the server no longer finds
   * gets the same answer again.
   */
  function memberChanged(result: MutationFailure, close: () => void, retry?: () => void) {
    if (result.code !== MEMBER_CHANGED) return false;
    close();
    toast.failed(result.message, { retry });
    return true;
  }

  async function reissue(member: MemberRow) {
    const result = await vm.reissue(member.memberId);
    if (isFailure(result)) {
      if (memberChanged(result, () => setFocusTarget({ kind: "heading" }))) return;
      if (result.message) {
        const isRefusal = result.code !== undefined && REISSUE_REFUSALS.has(result.code);
        toast.failed(
          isRefusal ? result.message : "Could not issue a sign-in code. Try again.",
          isRefusal ? undefined : { retry: () => void reissue(member) },
        );
      }
      return;
    }
    if (result.accessCode) {
      toast.clearFailures();
      setTask({ kind: "code", member: result.member, code: result.accessCode, returnTo: { kind: "menu", memberId: member.memberId } });
    }
  }

  async function changeRole(member: MemberRow & { role: MemberRole }, role: MemberRole) {
    const result = await vm.changeRole(member.memberId, role);
    if (isFailure(result)) {
      if (!memberChanged(result, () => closeTask({ kind: "heading" }))) setRoleError(result.message);
      return;
    }
    toast.done(`${memberInSentence(member)} is now ${role === "operator" ? "an" : "a"} ${memberRoles[role].toLowerCase()}.`);
    closeTask({ kind: "menu", memberId: member.memberId });
    if (member.memberId === access.memberId) onAccessChange();
  }

  async function changePresets(member: MemberRow, presets: MemberPreset[]) {
    const result = await vm.changeRole(member.memberId, "operator", presets);
    if (isFailure(result)) {
      if (!memberChanged(result, () => closeTask({ kind: "heading" }))) setRoleError(result.message);
      return;
    }
    toast.done(`${memberInSentence(member)} now holds ${presetLabels(presets)}.`);
    closeTask({ kind: "menu", memberId: member.memberId });
    if (member.memberId === access.memberId) onAccessChange();
  }

  async function deactivate(member: MemberRow) {
    const result = await vm.deactivate(member.memberId);
    if (isFailure(result)) {
      if (memberChanged(result, () => closeTask({ kind: "heading" }))) return;
      if (result.message) setTask({ kind: "deactivate", member, error: result.message });
      return;
    }
    toast.done(`${memberInSentence(member)} was deactivated.`);
    closeTask(nextMenuTarget(members ?? [], member.memberId));
  }

  async function add(input: Parameters<typeof vm.add>[0]) {
    const result = await vm.add(input);
    if (isFailure(result)) {
      if (!memberChanged(result, () => { setAdding(false); setFocusTarget({ kind: "add" }); }, () => void add(input))) setAddError(result.message);
      return;
    }
    setAdding(false);
    toast.done(`${memberInSentence(result.member)} was added.`);
    if (result.accessCode) {
      setTask({ kind: "code", member: result.member, code: result.accessCode, returnTo: { kind: "add" } });
    } else {
      setFocusTarget({ kind: "menu", memberId: result.member.memberId });
    }
  }

  if (vm.status === "unavailable") {
    return (
      <Page type="register">
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Members unavailable</Heading>}
          description="Could not confirm that you have workspace administration here. An administrator of this workspace can grant it."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!vm.directory && vm.status === "loading") return <WorkspacePending view="members" />;
  if (!vm.directory) {
    return (
      <Page type="register">
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load members</Heading>}
          endContent={<Button label="Retry" variant="secondary" isLoading={vm.isFetching} onClick={vm.retry} />}
        />
      </Page>
    );
  }
  const { directory } = vm;
  const count = directory.members.length;
  const notice = vm.status === "error" ? (
    <Banner
      status="error"
      role="alert"
      title={<Heading level={2}>{vm.current ? "Could not refresh members" : "Could not load that page of members"}</Heading>}
      description={vm.loadedAt
        ? <>Showing the last loaded list from <DateText value={new Date(vm.loadedAt).toISOString()} withTime />.</>
        : "Showing the last loaded list."}
      endContent={<Button label="Retry" variant="secondary" isLoading={vm.isFetching} onClick={vm.retry} />}
    />
  ) : undefined;
  const pagination = (vm.page > 1 || vm.hasMore) ? (
    <Pagination
      variant="none"
      page={vm.page}
      hasMore={vm.hasMore}
      onChange={vm.goTo}
      isDisabled={!vm.settled}
      label="Member pages"
    />
  ) : undefined;
  const overlays = (
    <>
      <AddMemberDialog
        isOpen={adding}
        method={directory.signInMethod}
        busy={vm.busy}
        error={addError}
        onClose={() => { setAdding(false); setAddError(""); setFocusTarget({ kind: "add" }); }}
        onSubmit={(input) => void add(input)}
      />
      {task?.kind === "role" && (
        <ChangeRoleDialog
          member={task.member}
          busy={vm.busy}
          error={roleError}
          onClose={() => closeTask({ kind: "menu", memberId: task.member.memberId })}
          onSubmit={(role) => void changeRole(task.member, role)}
        />
      )}
      {task?.kind === "presets" && (
        <ChangePresetsDialog
          member={task.member}
          busy={vm.busy}
          error={roleError}
          onClose={() => closeTask({ kind: "menu", memberId: task.member.memberId })}
          onSubmit={(presets) => void changePresets(task.member, presets)}
        />
      )}
      {task?.kind === "deactivate" && (
        <ConfirmDialog
          onClose={() => closeTask({ kind: "menu", memberId: task.member.memberId })}
          title={`Deactivate ${memberLabel(task.member)}?`}
          description={`${memberInSentence(task.member)} is signed out now. Their sign-in code, linked identity, review grants, audit engagement access and assignments end. Records they made stay attributed to them.`}
          error={task.error}
          actionLabel={task.error ? "Retry deactivation" : "Deactivate member"}
          isBusy={vm.busy}
          onConfirm={() => void deactivate(task.member)}
        />
      )}
      {task?.kind === "code" && (
        <OneTimeCodeDialog
          member={task.member}
          code={task.code}
          onClose={() => closeTask(task.returnTo)}
        />
      )}
    </>
  );

  return (
    <Page type="register" notice={notice} overlays={overlays}>
      {count === 0 && vm.page === 1 ? (
        <EmptyState
          title="No members yet"
          headingLevel={2}
          description="Use Add member to give operators, reviewers, testers and participants access to this workspace."
        />
      ) : (
        <ContentStack as="section" aria-label="Workspace members">
          {count > 0 ? (
            <MemberTable
              members={directory.members}
              method={directory.signInMethod}
              selfId={access.memberId}
              isFetching={vm.isFetching}
              pagination={pagination}
              onAction={act}
            />
          ) : (
            <>
              <EmptyState
                isCompact
                title="No members on this page"
                headingLevel={2}
                description="The list changed since this page was read. Return to the previous page to see the current members."
              />
              {pagination}
            </>
          )}
        </ContentStack>
      )}
    </Page>
  );
}
