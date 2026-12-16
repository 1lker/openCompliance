import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { readOnlyMessage } from "../example-roles/ExampleRoleNotice";
import { ApiError, isExampleReadOnlyError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import {
  LOGO_ACCEPT,
  LOGO_LIMIT_TEXT,
  LOGO_MAX_BYTES,
  removeWorkspaceLogo,
  uploadWorkspaceLogo,
  workspaceBrandKeys,
  type WorkspaceBrand,
} from "./workspaceBrand";

function uploadFailure(failure: unknown) {
  if (isExampleReadOnlyError(failure)) return readOnlyMessage;
  if (failure instanceof ApiError && failure.status === 413) return `The file is too large. ${LOGO_LIMIT_TEXT}`;
  if (failure instanceof ApiError && failure.status === 400) return `Choose an image file. ${LOGO_LIMIT_TEXT}`;
  return "Could not save the logo. Try again.";
}

/** Uploads, replaces or removes the workspace's logo (DESIGN.md pattern 2: a form of one field opens in a dialog). */
export default function WorkspaceLogoDialog({ access, hasLogo, isOpen, onClose }: {
  access: WorkspaceAccess;
  hasLogo: boolean;
  isOpen: boolean;
  onClose: () => void;
}) {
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
      toast.done("Logo saved");
      onClose();
    },
    onError: (failure) => setError(uploadFailure(failure)),
  });
  const remove = useMutation({
    mutationFn: () => removeWorkspaceLogo(access, withRequestTimeout()),
    onSuccess: (brand) => {
      saved(brand);
      toast.done("Logo removed");
      onClose();
    },
    onError: (failure) => setError(isExampleReadOnlyError(failure) ? readOnlyMessage : "Could not remove the logo. Try again."),
  });
  const busy = upload.isPending || remove.isPending;

  function submit() {
    if (busy) return;
    if (!file) {
      setProblem("Choose an image.");
      return;
    }
    if (file.size > LOGO_MAX_BYTES) {
      setProblem(`The file is too large. ${LOGO_LIMIT_TEXT}`);
      return;
    }
    setError("");
    upload.mutate(file);
  }

  return (
    <FormDialog
      isOpen={isOpen}
      title="Logo"
      submitLabel="Save logo"
      isSubmitting={upload.isPending}
      isDirty={file !== null}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
      secondaryActions={hasLogo ? (
        <Button
          label="Remove logo"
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
        label="Image"
        value={file}
        accept={LOGO_ACCEPT}
        description={LOGO_LIMIT_TEXT}
        isDisabled={busy}
        status={problem ? { type: "error", message: problem } : undefined}
        onChange={(next) => {
          setFile(Array.isArray(next) ? next[0] ?? null : next);
          setProblem(undefined);
          setError("");
        }}
      />
    </FormDialog>
  );
}
