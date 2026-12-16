import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isExampleReadOnlyError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { sessionNamesKeys, type SessionNames } from "../workspace-session/sessionNames";
import { nameProblemText, renameWorkspace, workspaceNameProblem } from "./workspaceName";

/** Names the workspace: the one field the Settings dialog's workspace section lets an administrator change (DESIGN.md pattern 2: a form of one field opens in a dialog). */
export default function WorkspaceNameDialog({ access, name, isOpen, onClose }: {
  access: WorkspaceAccess;
  /** The name the workspace has now, or empty while it has none. */
  name: string;
  isOpen: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [draft, setDraft] = useState(name);
  const [problem, setProblem] = useState<string>();
  const [error, setError] = useState("");
  const nameRef = useRef(name);
  nameRef.current = name;
  useEffect(() => {
    if (!isOpen) return;
    setDraft(nameRef.current);
    setProblem(undefined);
    setError("");
  }, [isOpen]);

  const rename = useMutation({
    mutationFn: (next: string) => renameWorkspace(access, next, withRequestTimeout()),
    onSuccess: (saved) => {
      queryClient.setQueryData<SessionNames>(sessionNamesKeys.all(access), (current) => ({ ...current, workspaceName: saved }));
      toast.done(t("settings.nameSaved"));
      onClose();
    },
    onError: (failure) => {
      setError(isExampleReadOnlyError(failure)
        ? "settings.readOnly"
        : failure instanceof ApiError && failure.status === 400
        ? "settings.nameLength"
        : "settings.nameFailed");
    },
  });

  function submit() {
    if (rename.isPending) return;
    const message = workspaceNameProblem(draft);
    if (message) {
      setProblem(message);
      return;
    }
    setError("");
    rename.mutate(draft);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={t("settings.workspaceName")}
      submitLabel={t("settings.saveName")}
      isSubmitting={rename.isPending}
      isDirty={draft.trim() !== name}
      error={error ? t(error) : undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label={t("settings.name")}
        value={draft}
        onChange={(value) => {
          setDraft(value ?? "");
          setProblem(undefined);
        }}
        hasAutoFocus
        isRequired
        isDisabled={rename.isPending}
        autoComplete="off"
        status={problem ? { type: "error", message: nameProblemText(problem) } : undefined}
      />
    </FormDialog>
  );
}
