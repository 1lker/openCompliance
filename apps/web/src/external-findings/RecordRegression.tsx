import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { useMutation } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { withRequestTimeout } from "../shared/timeouts";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CreateFindingForm } from "./CreateFindingForm";
import { buildFindingsRouteSearch, createErrorMessage, resolveRequestId, validateCreateFinding, type RequestCache } from "./helpers";
import { createExternalFinding, type Finding } from "./transport";

interface Props {
  access: WorkspaceAccess;
  previous: Finding;
}

export function RecordRegression(props: Props) {
  const { t } = useTranslation("audit-review");
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button label={t("recordRegression")} variant="secondary" onClick={() => setOpen(true)} />
      <OverlayPresence value={open}>
        <RegressionDrawer {...props} close={() => setOpen(false)} />
      </OverlayPresence>
    </>
  );
}

function RegressionDrawer({ access, previous, close }: Props & { close: () => void }) {
  const { t } = useTranslation("audit-review");
  const { onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const toast = useActionToast();
  const [title, setTitle] = useState(previous.title);
  const [scope, setScope] = useState(previous.scope);
  const [tester, setTester] = useState("");
  const [owner, setOwner] = useState("");
  const [testers, setTesters] = useState<ReadonlySet<string>>(new Set());
  const [owners, setOwners] = useState<ReadonlySet<string>>(new Set());
  const [submitted, setSubmitted] = useState(false);
  const request = useRef<RequestCache | null>(null);
  const validation = validateCreateFinding(title, scope, tester, owner, testers, owners);
  const save = useMutation({
    mutationFn: () => {
      const input = {
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        regressionOf: previous.id,
        title: validation.normalizedTitle,
        scope: validation.normalizedScope,
        testerMemberId: tester,
        remediationOwnerMemberId: owner,
      };
      return createExternalFinding({ ...input, requestId: resolveRequestId(request, JSON.stringify(input)) }, withRequestTimeout());
    },
  });

  return (
    <CreateFindingForm
      isOpen
      regressionOf={previous}
      access={access}
      title={title}
      onTitleChange={setTitle}
      scope={scope}
      onScopeChange={setScope}
      testerId={tester}
      onTesterIdChange={setTester}
      onReturnedTesterIdsChange={setTesters}
      ownerId={owner}
      onOwnerIdChange={setOwner}
      onReturnedOwnerIdsChange={setOwners}
      submitted={submitted}
      busy={save.isPending}
      error={save.error instanceof ApiError && save.error.status === 400
        ? t("checkTheFieldsAndConfirmTheEarlierFinding")
        : save.isError ? createErrorMessage(save.error) : ""}
      validation={validation}
      onAuthFailure={onAccessChange}
      onSubmit={async () => {
        setSubmitted(true);
        if (!validation.isValid || save.isPending) return;
        save.mutate(undefined, {
          onSuccess: (finding) => {
            if (finding.workspaceId !== access.workspaceId) return onAccessChange();
            close();
            toast.done(t("regressionRecorded"));
            const narrow = window.matchMedia("(width < 40rem)").matches;
            onNavigateSearch(buildFindingsRouteSearch(narrow ? { findingId: finding.id } : { peekId: finding.id }), { replace: false });
          },
        });
      }}
      onCancel={close}
    />
  );
}
