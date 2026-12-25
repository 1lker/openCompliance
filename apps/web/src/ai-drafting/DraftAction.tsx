import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { formatNumber } from "../i18n";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { OriginText } from "../security-questionnaires/AnswerSource";
import { InlineFacts, Rows, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { reachesSection } from "../workspace-session/capabilities";
import { availabilityKey, readAvailability, requestDraft, type DraftInput } from "./transport";

export function useDraftingAction(access: WorkspaceAccess) {
  const [open, setOpen] = useState(false);
  const allowed = reachesSection(access, "draftingAvailability");
  const availability = useQuery({
    queryKey: availabilityKey(access),
    queryFn: ({ signal }) => readAvailability(signal),
    enabled: allowed,
    gcTime: 0,
  });
  const available = allowed && availability.isSuccess && availability.data;
  return { available, setOpen, visible: allowed && (available || open) };
}

export default function DraftAction({ access, input, drafting, busy, visitor, prepare, onAccept, onScopeFailure }: {
  access: WorkspaceAccess;
  input: DraftInput;
  drafting: ReturnType<typeof useDraftingAction>;
  visitor?: boolean;
  prepare?: (text: string) => { base: string; text: string };
  onScopeFailure: (error: ControlScopeError) => void;
  busy: boolean;
  onAccept: (text: string, base: string) => void;
}) {
  const { available, setOpen } = drafting;
  const policy = "templateId" in input;
  const { t } = useTranslation(policy ? "policies-risks-checks" : "privacy", { keyPrefix: "aiDraft" });
  const cache = useQueryClient();
  const [edited, setEdited] = useState<string>();
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const draft = useMutation({
    mutationFn: async (signal: AbortSignal) => {
      const result = await requestDraft(access, input, signal);
      const suggestion = prepare?.(result.text) ?? { base: result.text, text: result.text };
      return { ...suggestion, sources: result.sources };
    },
    gcTime: 0,
    onError: (error) => {
      if (error instanceof ControlScopeError) {
        onScopeFailure(error);
      } else if (error instanceof ApiError && apiErrorCode(error) !== "collection_paused" && (error.status === 409 || error.status === 400)) {
        const queryKey = availabilityKey(access);
        if (error.status === 409) cache.setQueryData(queryKey, false);
        void cache.invalidateQueries({ queryKey, exact: true });
      }
    },
  });

  function start() {
    controller.current = new AbortController();
    setOpen(true);
    draft.mutate(controller.current.signal);
  }

  function close() {
    controller.current?.abort();
    setOpen(false);
    draft.reset();
    setEdited(undefined);
  }

  const text = edited ?? draft.data?.text ?? "";
  const status = draft.error instanceof ApiError ? draft.error.status : undefined;
  const problem = apiErrorCode(draft.error) === "collection_paused" ? "paused" : status === 409 ? "off" : status === 404 ? "missing" : status === 400 ? "invalid" : "failed";
  const retryable = problem === "failed" && !(draft.error instanceof ControlScopeError);

  return (
    <>
      {available && <Button variant="secondary" label={t("action")} isDisabled={busy} onClick={start} />}
      <FormDialog
        isOpen={!draft.isIdle}
        title={t("title")}
        onClose={close}
        cancelLabel={t("cancel")}
        isDirty={!!draft.data && text !== draft.data.text}
        error={draft.isError && !(draft.error instanceof ControlScopeError) ? t(problem) : undefined}
        secondaryActions={draft.data ? (
          <Button variant="primary" label={t("accept")} isDisabled={busy || !text.trim()}
            onClick={() => { if (draft.data) onAccept(text, draft.data.base); close(); }} />
        ) : draft.isError && available && retryable ? (
          <Button variant="secondary" label={t("retry")} onClick={start} />
        ) : undefined}
      >
        {visitor && <Text>{t("visitor")}</Text>}
        {draft.isPending && <Text role="status">{t("loading")}</Text>}
        {draft.data && (
          <>
            <TextArea label={t("field")} labelTooltip={t("hint")} value={text} rows={policy ? 6 : 5} onChange={setEdited} />
            <TightStack>
              <Text weight="semibold">{t("sources")}</Text>
              <Rows aria-label={t("sources")}>
                {draft.data.sources.map(({ kind, id, title, revision, origin }) => (
                  <ListItem key={kind + ":" + id} label={<Text dir="auto">{kind === "workspace" ? t("workspace") : title}</Text>}
                    description={<InlineFacts items={[
                      revision != null && t("revision", { source: t(kind), revision: formatNumber(revision) }),
                      origin && <OriginText key="origin" origin={origin} />,
                    ]} />} />
                ))}
              </Rows>
            </TightStack>
          </>
        )}
      </FormDialog>
    </>
  );
}
