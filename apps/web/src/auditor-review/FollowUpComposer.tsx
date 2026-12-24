import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import type { Observation, WorkspaceAccess } from "../api";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { Actions, ContentStack, Region } from "../ui/layout";
import { useUnsavedText } from "../ui/overlay/useUnsavedText";
import { MessagePicker } from "./MessageTemplates";
import { buildObservationOptions, countActiveFollowUps, nextAttempt, wholeCheckScope } from "./selectors";
import type { RequestTracker, ReviewFollowUp, WriteOutcome } from "./types";

export function FollowUpComposer({
  followUps,
  observations,
  role,
  busy,
  reloadGeneration,
  resetGeneration,
  onSubmitFollowUp,
  children,
}: {
  followUps: ReviewFollowUp[];
  observations: Observation[];
  role: WorkspaceAccess["role"];
  busy: boolean;
  reloadGeneration: number;
  resetGeneration: number;
  onSubmitFollowUp: (
    observationId: string | null,
    prompt: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ) => Promise<WriteOutcome>;
  children?: ReactNode;
}) {
  const { t } = useTranslation("audit-review");
  const [formOpen, setFormOpen] = useState(false);
  const [scope, setScope] = useState<string>(wholeCheckScope);
  const [prompt, setPrompt] = useState("");

  const triggerRef = useRef<HTMLButtonElement>(null);
  const requestRef = useRef<RequestTracker | undefined>(undefined);

  useEffect(() => {
    requestRef.current = undefined;
  }, [reloadGeneration]);

  useEffect(() => {
    if (resetGeneration === 0) return;
    requestRef.current = undefined;
    setPrompt("");
    setScope(wholeCheckScope);
    setFormOpen(false);
  }, [resetGeneration]);

  const observationOptions = buildObservationOptions(observations);
  const activeCount = useMemo(() => countActiveFollowUps(followUps), [followUps]);
  const isReviewer = role === "reviewer";
  const unsaved = useUnsavedText(formOpen && prompt.trim() !== "", t("followUpRequests"), { isSaving: formOpen && busy });

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = prompt.trim();
    if (!trimmed || busy) return;
    const tracker = nextAttempt(requestRef);
    const observationId = scope === wholeCheckScope ? null : scope;
    const outcome = await onSubmitFollowUp(observationId, trimmed, tracker, () => {
      requestRef.current = undefined;
      setPrompt("");
      setScope(wholeCheckScope);
      setFormOpen(false);
    });
    if (outcome === "applied") {
      window.requestAnimationFrame(() => triggerRef.current?.focus());
    }
  }

  return (
    <Region
      isDescriptionShown
      title={t("followUpRequests")}
      level={3}
      headingId="follow-ups-heading"
      description={followUps.length === 0 ? t("noFollowUpRequestsYet") : undefined}
      meta={followUps.length > 0 ? t("followUpTotals", { active: formatCount(activeCount), total: formatCount(followUps.length) }) : undefined}
      actions={isReviewer && !formOpen ? (
        <Button
          ref={triggerRef}
          label={t("requestFollowUp")}
          variant="secondary"
          isDisabled={busy}
          onClick={() => {
            requestRef.current = { id: createRequestId(), attempts: 0 };
            setFormOpen(true);
          }}
        />
      ) : undefined}
    >
      {isReviewer && formOpen && (
        <form onSubmit={(event) => void handleSubmit(event)}>
          <ContentStack>
            <FormLayout defaultOptionality="required">
              <Selector
                label={t("scopedTarget")}
                labelTooltip={t("pinThisFollowUpToASpecificObservation")}
                options={observationOptions}
                value={scope}
                onChange={setScope}
                isDisabled={busy}
              />
              <MessagePicker value={prompt} onChange={setPrompt} busy={busy} limit={TEXT_MAX} />
              <TextArea
                label={t("requestedClarificationOrArtifact")}
                value={prompt}
                onChange={setPrompt}
                rows={3}
                maxLength={TEXT_MAX}
                isRequired
                isDisabled={busy}
                hasAutoFocus
              />
            </FormLayout>
            <Actions stretchBelow="narrow">
              <Button
                type="submit"
                label={t("sendFollowUpRequest")}
                isLoading={busy}
                isDisabled={!prompt.trim() || busy}
              />
              <Button
                label={t("cancel")}
                variant="ghost"
                isDisabled={busy}
                onClick={() => {
                  requestRef.current = undefined;
                  setFormOpen(false);
                  window.requestAnimationFrame(() => triggerRef.current?.focus());
                }}
              />
            </Actions>
          </ContentStack>
        </form>
      )}
      {children}
      {unsaved.dialog}
    </Region>
  );
}
