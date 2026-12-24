import { Button } from "@astryxdesign/core/Button";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { applyListChanges, RecordChangedError, saveOverRead } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { SettingRow } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";

async function frameOrigins(
  access: WorkspaceAccess,
  signal: AbortSignal,
  change?: { origins: string[]; expectedOrigins: string[] },
): Promise<string[]> {
  const data = await requestControlPayload("/api/workspace/frame-origins", access, {
    signal,
    ...(change && { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(change) }),
  });
  if (!Array.isArray(data.origins) || !data.origins.every((item) => typeof item === "string")) {
    throw new Error("Invalid frame origins");
  }
  return data.origins;
}

export function FrameOrigins({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  const toast = useActionToast();
  const client = useQueryClient();
  const queryKey = ["frame-origins", ...sessionScopeKey(access)];
  const query = useQuery({ queryKey, queryFn: ({ signal }) => frameOrigins(access, signal) });
  const [draft, setDraft] = useState<string>();
  /** The sites the dialog opened on. */
  const [opened, setOpened] = useState<string[]>([]);
  const save = useMutation({
    // Only the sites this person added or removed change: a site someone else added meanwhile stays.
    mutationFn: (origins: string[]) => saveOverRead({
      opened,
      save: async (read) => ({
        saved: await frameOrigins(access, withRequestTimeout(), {
          origins: applyListChanges(opened, origins, read), expectedOrigins: read,
        }),
        isMerged: read !== opened,
      }),
      reload: () => frameOrigins(access, withRequestTimeout()),
      // An empty list blocks every site, so it is only saved over the sites the person saw.
      changesForm: (saved) => origins.length === 0 && saved.length > 0,
    }),
    onSuccess: ({ saved, isMerged }) => {
      client.setQueryData(queryKey, saved);
      // After a merge the dialog stays open on the saved list, which also holds what someone else changed.
      if (isMerged) show(saved);
      else setDraft(undefined);
      toast.done(t("frames.saved"));
    },
    onError: (failure) => {
      if (!(failure instanceof RecordChangedError)) return;
      const saved = failure.saved as string[];
      client.setQueryData(queryKey, saved);
      show(saved);
    },
  });
  function show(origins: string[]) {
    setOpened(origins);
    setDraft(origins.join("\n"));
  }
  const failed = save.error instanceof RecordChangedError ? t("frames.changed") : t("frames.saveFailed");
  const invalid = save.error instanceof ApiError && save.error.status === 400;
  const initial = opened.join("\n");
  return <>
    <SettingRow label={t("frames.title")}
      description={query.isError ? t("frames.failed") : query.data?.length ? t("frames.enabled") : t("frames.off")}
      value={query.isPending ? <InlineTextSkeleton label={t("frames.loading")} />
        : query.isError ? <Button variant="secondary" label={t("frames.retry")} onClick={() => void query.refetch()} />
        : <Button variant="secondary" label={t("frames.edit")} onClick={() => { save.reset(); show(query.data); }} />} />
    <FormDialog isOpen={draft !== undefined} title={t("frames.title")} cancelLabel={t("cancel")}
      submitLabel={t("frames.save")} isSubmitting={save.isPending} isDirty={draft !== initial}
      onClose={() => setDraft(undefined)} error={save.isError && !invalid ? failed : undefined}
      onSubmit={() => save.mutate((draft ?? "").split("\n").map((line) => line.trim()).filter(Boolean))}>
      <TextArea label={t("frames.origins")} labelTooltip={t("frames.hint")} isOptional
        value={draft ?? ""} onChange={(value) => { save.reset(); setDraft(value ?? ""); }}
        isDisabled={save.isPending} status={invalid ? { type: "error", message: t("frames.invalid") } : undefined} />
    </FormDialog>
  </>;
}
