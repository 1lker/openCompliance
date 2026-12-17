import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatNumber } from "../i18n";
import { ApiError } from "../shared/apiError";
import { Rows, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { reachesSection } from "../workspace-session/capabilities";
import { availabilityKey, readAvailability, requestDraft, type DraftInput } from "./transport";

export function useDraftingAvailable(access: WorkspaceAccess) {
  const allowed = reachesSection(access, "draftingAvailability");
  const availability = useQuery({
    queryKey: availabilityKey(access),
    queryFn: ({ signal }) => readAvailability(signal),
    enabled: allowed,
    gcTime: 0,
  });
  return allowed && availability.isSuccess && availability.data;
}

export default function DraftAction({ access, input, available, busy, onAccept }: {
  access: WorkspaceAccess;
  input: DraftInput;
  available: boolean;
  busy: boolean;
  onAccept: (text: string) => void;
}) {
  const policy = "templateId" in input;
  const { t } = useTranslation(policy ? "policies-risks-checks" : "privacy", { keyPrefix: "aiDraft" });
  const cache = useQueryClient();
  const [edited, setEdited] = useState<string>();
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const draft = useMutation({
    mutationFn: (signal: AbortSignal) => requestDraft(access, input, signal),
    gcTime: 0,
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) {
        const queryKey = availabilityKey(access);
        cache.setQueryData(queryKey, false);
        void cache.invalidateQueries({ queryKey, exact: true });
      }
    },
  });

  function start() {
    controller.current = new AbortController();
    draft.mutate(controller.current.signal);
  }

  function close() {
    controller.current?.abort();
    draft.reset();
    setEdited(undefined);
  }

  const text = edited ?? draft.data?.text ?? "";
  const status = draft.error instanceof ApiError ? draft.error.status : undefined;
  if (!available && draft.isIdle) return null;

  return (
    <>
      {available && <Button variant="secondary" label={t("action")} isDisabled={busy} onClick={start} />}
      <FormDialog
        isOpen={!draft.isIdle}
        title={t("title")}
        onClose={close}
        cancelLabel={t("cancel")}
        isDirty={!!draft.data && text !== draft.data.text}
        error={draft.isError ? t(status === 409 ? "off" : status === 404 ? "missing" : "failed") : undefined}
        secondaryActions={draft.data ? (
          <Button variant="primary" label={t("accept")} isDisabled={busy || !available || !text.trim()}
            onClick={() => { onAccept(text); close(); }} />
        ) : draft.isError && available && status !== 409 && status !== 404 ? (
          <Button variant="secondary" label={t("retry")} onClick={start} />
        ) : undefined}
      >
        {draft.isPending && <Text role="status">{t("loading")}</Text>}
        {draft.data && (
          <>
            <TextArea label={t("field")} description={t("hint")} value={text} rows={policy ? 6 : 5} onChange={setEdited} />
            <TightStack>
              <Text weight="semibold">{t("sources")}</Text>
              <Rows aria-label={t("sources")}>
                {draft.data.sources.map(({ kind, id, title, revision }) => (
                  <ListItem key={kind + ":" + id} label={<Text dir="auto">{kind === "workspace" ? t("workspace") : title}</Text>}
                    description={revision != null ? t("revision", { source: t(kind), revision: formatNumber(revision) }) : undefined} />
                ))}
              </Rows>
            </TightStack>
          </>
        )}
      </FormDialog>
    </>
  );
}
