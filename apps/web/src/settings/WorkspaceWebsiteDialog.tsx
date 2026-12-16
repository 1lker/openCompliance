import { translate } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isExampleReadOnlyError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { saveWorkspaceWebsite, websiteProblem, workspaceBrandKeys, type WorkspaceBrand } from "./workspaceBrand";

/** Saves the workspace's website and writes the saved brand into its query. */
export function useSaveWebsite(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (website: string) => saveWorkspaceWebsite(access, website, withRequestTimeout()),
    onSuccess: (brand) => queryClient.setQueryData<WorkspaceBrand>(workspaceBrandKeys.read(access), brand),
  });
}

export function websiteFailure(failure: unknown) {
  if (isExampleReadOnlyError(failure)) return translate("settings.readOnly");
  return failure instanceof ApiError && failure.status === 400
    ? translate("settings.invalidSite")
    : translate("settings.siteFailed");
}

/** The workspace's website (DESIGN.md pattern 2: a form of one field opens in a dialog). An empty field removes it. */
export default function WorkspaceWebsiteDialog({ access, website, isOpen, onClose }: {
  access: WorkspaceAccess;
  /** The website the workspace has now, or empty while it has none. */
  website: string;
  isOpen: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const toast = useActionToast();
  const [draft, setDraft] = useState(website);
  const [problem, setProblem] = useState<string>();
  const [error, setError] = useState("");
  const websiteRef = useRef(website);
  websiteRef.current = website;
  useEffect(() => {
    if (!isOpen) return;
    setDraft(websiteRef.current);
    setProblem(undefined);
    setError("");
  }, [isOpen]);

  const save = useSaveWebsite(access);

  function submit() {
    if (save.isPending) return;
    const message = websiteProblem(draft);
    if (message) {
      setProblem(message);
      return;
    }
    setError("");
    save.mutate(draft, {
      onSuccess: (brand) => {
        toast.done(brand.website ? t("settings.siteSaved") : t("settings.siteRemoved"));
        onClose();
      },
      onError: (failure) => setError(websiteFailure(failure)),
    });
  }

  return (
    <FormDialog
      isOpen={isOpen}
      title={t("settings.website")}
      submitLabel={t("settings.saveSite")}
      isSubmitting={save.isPending}
      isDirty={draft.trim() !== website}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label={t("settings.website")}
        type="url"
        inputMode="url"
        placeholder={t("settings.exampleSite")}
        value={draft}
        onChange={(value) => {
          setDraft(value ?? "");
          setProblem(undefined);
        }}
        hasAutoFocus
        isDisabled={save.isPending}
        autoComplete="url"
        status={problem ? { type: "error", message: problem } : undefined}
      />
    </FormDialog>
  );
}
