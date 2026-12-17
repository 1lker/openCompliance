import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { homeRecentActivityKey } from "../home/recentActivityQuery";
import { memberKeys } from "../members/queries";
import { ApiError, apiErrorCode, isExampleReadOnlyError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { sessionNamesKeys, type SessionNames } from "../workspace-session/sessionNames";
import { setMyName } from "./myName";
import { nameProblemText, workspaceNameProblem } from "./workspaceName";

/** The signed-in member names themselves (DESIGN.md pattern 2: a form of one field opens in a dialog). */
export default function MyNameDialog({ access, name, isOpen, onClose }: {
  access: WorkspaceAccess;
  /** The name the member has now, or empty while they have none. */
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

  const save = useMutation({
    mutationFn: (next: string) => setMyName(access, next, withRequestTimeout()),
    onSuccess: (saved) => {
      queryClient.setQueryData<SessionNames>(sessionNamesKeys.all(access), (current) => ({ ...current, displayName: saved }));
      // Members lists the member by name; every page of it read so far is read again.
      void queryClient.invalidateQueries({ queryKey: memberKeys.all(access) });
      // The change is an activity event, and Home, the page behind Settings, names the member in its recent activity.
      void queryClient.invalidateQueries({ queryKey: homeRecentActivityKey(access), exact: true });
      toast.done(t("settings.yourNameSaved"));
      onClose();
    },
    onError: (failure) => {
      setError(isExampleReadOnlyError(failure)
        ? "settings.readOnly"
        : apiErrorCode(failure) === "name_managed_by_directory"
        ? "settings.nameFromDirectory"
        : failure instanceof ApiError && failure.status === 400
        ? "settings.nameLength"
        : "settings.nameFailed");
    },
  });

  function submit() {
    if (save.isPending) return;
    const message = workspaceNameProblem(draft);
    if (message) {
      setProblem(message);
      return;
    }
    setError("");
    save.mutate(draft);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={t("setup.name")}
      submitLabel={t("settings.saveName")}
      isSubmitting={save.isPending}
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
        isDisabled={save.isPending}
        autoComplete="name"
        status={problem ? { type: "error", message: nameProblemText(problem) } : undefined}
      />
    </FormDialog>
  );
}
