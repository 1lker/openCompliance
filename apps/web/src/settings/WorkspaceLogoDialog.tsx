import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isExampleReadOnlyError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import {
  LOGO_ACCEPT,
  LOGO_MAX_BYTES,
  removeWorkspaceLogo,
  uploadWorkspaceLogo,
  workspaceBrandKeys,
  type WorkspaceBrand,
} from "./workspaceBrand";
import { fileScanRefusal } from "../shared/fileScan";

function uploadFailure(failure: unknown) {
  if (isExampleReadOnlyError(failure)) return "settings.readOnly";
  if (failure instanceof ApiError && failure.status === 413) return "settings.tooLarge";
  if (failure instanceof ApiError && failure.status === 400) return "settings.notImage";
  return "settings.logoFailed";
}

/** Uploads, replaces or removes the workspace's logo (DESIGN.md pattern 2: a form of one field opens in a dialog). */
export default function WorkspaceLogoDialog({ access, hasLogo, isOpen, onClose }: {
  access: WorkspaceAccess;
  hasLogo: boolean;
  isOpen: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [file, setFile] = useState<File | null>(null);
  const [problem, setProblem] = useState<string>();
  const [error, setError] = useState("");
  useEffect(() => {
    if (!isOpen) return;
    setFile(null);
    setProblem(undefined);
    setError("");
  }, [isOpen]);

  const saved = (brand: WorkspaceBrand) => queryClient.setQueryData(workspaceBrandKeys.read(access), brand);
  const upload = useMutation({
    mutationFn: (next: File) => uploadWorkspaceLogo(access, next, withRequestTimeout()),
    onSuccess: (brand) => {
      saved(brand);
      toast.done(t("settings.logoSaved"));
      onClose();
    },
    onError: (failure) => setError(fileScanRefusal(failure) ?? t(uploadFailure(failure))),
  });
  const remove = useMutation({
    mutationFn: () => removeWorkspaceLogo(access, withRequestTimeout()),
    onSuccess: (brand) => {
      saved(brand);
      toast.done(t("settings.logoRemoved"));
      onClose();
    },
    onError: (failure) => setError(t(isExampleReadOnlyError(failure) ? "settings.readOnly" : "settings.logoRemoveFailed")),
  });
  const busy = upload.isPending || remove.isPending;

  function submit() {
    if (busy) return;
    if (!file) {
      setProblem("settings.chooseImage");
      return;
    }
    if (file.size > LOGO_MAX_BYTES) {
      setProblem("settings.tooLarge");
      return;
    }
    setError("");
    upload.mutate(file);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={t("settings.logo")}
      submitLabel={t("settings.saveLogo")}
      isSubmitting={upload.isPending}
      isDirty={file !== null}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
      secondaryActions={hasLogo ? (
        <Button
          label={t("settings.removeLogo")}
          variant="ghost"
          isLoading={remove.isPending}
          isDisabled={busy}
          onClick={() => {
            setError("");
            remove.mutate();
          }}
        />
      ) : undefined}
    >
      <FileInput
        label={t("settings.image")}
        value={file}
        accept={LOGO_ACCEPT}
        labelTooltip={t("settings.logoLimit")}
        isDisabled={busy}
        status={problem ? { type: "error", message: t(problem) } : undefined}
        onChange={(next) => {
          setFile(Array.isArray(next) ? next[0] ?? null : next);
          setProblem(undefined);
          setError("");
        }}
      />
    </FormDialog>
  );
}
