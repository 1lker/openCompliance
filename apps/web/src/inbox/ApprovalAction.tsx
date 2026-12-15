import { Button } from "@astryxdesign/core/Button";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApproveChangeDialog } from "../change-records/ChangeApprovalDialogs";
import { canApproveChangeIndependently, canApproveChanges } from "../change-records/changeActions";
import { useChangeMutationsSync, useChangeRecordQuery } from "../change-records/queries";
import { isValidChangeId, parseChangeRegisterRoute } from "../change-records/route";
import type { ChangeRecord } from "../change-records/types";
import { parsePoliciesRoute } from "../policies/policyRoute";
import { viewSearchForLocation } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { useActionToast } from "../ui/feedback";
import { reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import { PolicyApproval } from "./PolicyApproval";
import type { InboxItem } from "./transport";

type Props = { access: WorkspaceAccess; item: InboxItem; onReviewed: () => void };

export function ApprovalAction(props: Props) {
  const { access, item } = props;
  if (item.category !== "approvals" || !["policy_approval_requested", "approval_requested"].includes(item.event)) return null;
  const target = URL.parse(item.linkPath, window.location.origin);
  if (!target || target.origin !== window.location.origin) return null;
  const search = viewSearchForLocation(target.pathname, target.search);
  const params = new URLSearchParams(search);
  const view = params.get("view");
  if (view === "policies" && !isRoleRestricted(access, view) && reachesSection(access, "reviewPolicy")) {
    const route = parsePoliciesRoute(search);
    if (route.kind === "record" && route.target.policyId) {
      return <PolicyApproval {...props} policyId={route.target.policyId} />;
    }
  }
  if (view === "changes" && item.event === "approval_requested" && !isRoleRestricted(access, view) && canApproveChanges(access)) {
    const id = params.get("changeId") ?? parseChangeRegisterRoute(search).peekId;
    if (isValidChangeId(id)) return <ChangeApproval {...props} changeId={id} />;
  }
  return null;
}

function ChangeApproval({ access, item, changeId, onReviewed }: Props & { changeId: string }) {
  const { onAccessChange } = useWorkspaceRoute();
  const { detail, fetching, error } = useChangeRecordQuery(access, changeId, onAccessChange);
  const { invalidateListAndRecord } = useChangeMutationsSync(access);
  const [selected, setSelected] = useState<ChangeRecord | null>(null);
  const toast = useActionToast();
  const change = detail?.change;
  if (!selected && (!change || fetching || error || !canApproveChangeIndependently(access, change)
    || (change.submittedAt && Date.parse(change.submittedAt) > Date.parse(item.createdAt)))) return null;
  return (
    <>
      <Button label="Approve" aria-label={`Approve: ${item.title}`} variant="secondary" size="sm"
        onClick={() => { if (change) setSelected(change); }} />
      <ApproveChangeDialog
        isOpen={selected !== null}
        access={access}
        record={selected}
        onClose={() => setSelected(null)}
        onSaved={(saved, message) => {
          setSelected(null);
          invalidateListAndRecord(saved.id);
          toast.done(message);
          onReviewed();
        }}
        onAccessChange={onAccessChange}
      />
    </>
  );
}
