import { Button } from "@astryxdesign/core/Button";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { SettingRow } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";

async function frameOrigins(access: WorkspaceAccess, signal: AbortSignal, origins?: string[]): Promise<string[]> {
  const data = await requestControlPayload("/api/workspace/frame-origins", access, {
    signal,
    ...(origins && { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ origins }) }),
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
  const save = useMutation({
    mutationFn: (origins: string[]) => frameOrigins(access, withRequestTimeout(), origins),
    onSuccess: (origins) => {
      client.setQueryData(queryKey, origins);
      setDraft(undefined);
      toast.done(t("frames.saved"));
    },
  });
  const invalid = save.error instanceof ApiError && save.error.status === 400;
  const initial = query.data?.join("\n") ?? "";
  return <>
    <SettingRow label={t("frames.title")}
      description={query.isError ? t("frames.failed") : query.data?.length ? t("frames.enabled") : t("frames.off")}
      value={query.isPending ? <InlineTextSkeleton label={t("frames.loading")} />
        : query.isError ? <Button variant="secondary" label={t("frames.retry")} onClick={() => void query.refetch()} />
        : <Button variant="secondary" label={t("frames.edit")} onClick={() => { save.reset(); setDraft(initial); }} />} />
    <FormDialog isOpen={draft !== undefined} title={t("frames.title")} cancelLabel={t("cancel")}
      submitLabel={t("frames.save")} isSubmitting={save.isPending} isDirty={draft !== initial}
      onClose={() => setDraft(undefined)} error={save.isError && !invalid ? t("frames.saveFailed") : undefined}
      onSubmit={() => save.mutate((draft ?? "").split("\n").map((line) => line.trim()).filter(Boolean))}>
      <TextArea label={t("frames.origins")} labelTooltip={t("frames.hint")} isOptional
        value={draft ?? ""} onChange={(value) => { save.reset(); setDraft(value ?? ""); }}
        isDisabled={save.isPending} status={invalid ? { type: "error", message: t("frames.invalid") } : undefined} />
    </FormDialog>
  </>;
}
