import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { availabilityKey } from "../ai-drafting/transport";
import type { WorkspaceAccess } from "../api";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { DRAFTING_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { draftQuestion, readQuestionnaire, suggestAnswers, type QuestionnaireDetail } from "./transport";

export type BulkDraftEnd =
  | { kind: "done"; filled: number }
  | { kind: "stopped" }
  | { kind: "off" }
  | { kind: "failed"; error: unknown };

const isOpen = (detail: QuestionnaireDetail, position: number) =>
  detail.questions.find((question) => question.position === position && question.state === "open");

/**
 * Answers every open question of a questionnaire: first from reviewed answers and policies, then with one AI draft
 * after another. The questions go one at a time, so a small provider plan or a self-hosted model is never asked for
 * several drafts at once, each draft is stored as it arrives, and stopping or leaving the page loses none.
 */
export function useBulkDraft(access: WorkspaceAccess, questionnaireId: string, onProgress: (detail: QuestionnaireDetail) => void) {
  const queryClient = useQueryClient();
  const running = useRef<AbortController | null>(null);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  useEffect(() => () => running.current?.abort(), []);

  async function run(signal: AbortSignal): Promise<BulkDraftEnd> {
    let filled = 0;
    try {
      const suggested = await suggestAnswers(access, questionnaireId, withRequestTimeout(signal));
      let detail: QuestionnaireDetail = suggested;
      filled += suggested.filled;
      onProgress(detail);
      const positions = detail.questions.filter((question) => question.state === "open").map((question) => question.position);
      for (const [done, position] of positions.entries()) {
        setProgress({ done, total: positions.length });
        const question = isOpen(detail, position);
        if (!question) continue;
        try {
          const drafted = await draftQuestion(access, questionnaireId, position, question.revision,
            withRequestTimeout(signal, DRAFTING_TIMEOUT_MS));
          detail = drafted;
          filled += drafted.filled;
        } catch (error) {
          // Someone answered this question meanwhile: their answer stays, and the rest goes on.
          if (signal.aborted || apiErrorCode(error) !== "stale_revision") throw error;
          detail = await readQuestionnaire(access, questionnaireId, withRequestTimeout(signal));
        }
        if (signal.aborted) return { kind: "stopped" };
        onProgress(detail);
      }
      return { kind: "done", filled };
    } catch (error) {
      if (signal.aborted) return { kind: "stopped" };
      if (error instanceof ApiError && apiErrorCode(error) === "drafting_not_configured") {
        const queryKey = availabilityKey(access);
        queryClient.setQueryData(queryKey, false);
        void queryClient.invalidateQueries({ queryKey, exact: true });
        return { kind: "off" };
      }
      return { kind: "failed", error };
    }
  }

  return {
    progress,
    /** `null` when a run is already going. */
    async start(total: number): Promise<BulkDraftEnd | null> {
      if (running.current) return null;
      const controller = new AbortController();
      running.current = controller;
      setProgress({ done: 0, total });
      const end = await run(controller.signal);
      running.current = null;
      setProgress(null);
      return end;
    },
    /** Stops after the drafts made so far; the one being written is dropped. */
    stop: () => running.current?.abort(),
  };
}
