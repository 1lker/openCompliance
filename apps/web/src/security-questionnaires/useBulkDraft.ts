import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import { availabilityKey } from "../ai-drafting/transport";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { DRAFTING_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { draftQuestion, readQuestionnaire, suggestAnswers, type QuestionnaireDetail } from "./transport";

export type BulkDraftEnd =
  /** `failed`: questions whose draft could not be made, which stay open. */
  | { kind: "done"; filled: number; failed: number }
  | { kind: "stopped" }
  | { kind: "off" }
  /** A paused installation, such as a restored copy, sends nothing to the model. */
  | { kind: "paused" }
  | { kind: "failed"; error: unknown };

/** Drafts that may fail one after another before the provider counts as down, rather than the questions as difficult. */
const MAX_FAILURES_IN_A_ROW = 3;

/** Whether no other question can be drafted either: the session, the questionnaire or drafting itself is gone. */
const endsRun = (error: unknown) => error instanceof ControlScopeError
  || (error instanceof ApiError && [401, 403, 404].includes(error.status))
  || ["drafting_not_configured", "collection_paused", "questionnaire_completed"].includes(apiErrorCode(error) ?? "");

const isOpen = (detail: QuestionnaireDetail, position: number) =>
  detail.questions.find((question) => question.position === position && question.state === "open");

/**
 * Answers every open question of a questionnaire: first from reviewed answers and policies, then with one AI draft
 * after another. The questions go one at a time, so a small provider plan or a self-hosted model is never asked for
 * several drafts at once, each draft is stored as it arrives, and stopping or leaving the page loses none. A question
 * that fails is passed over, and so is the one at `answering`, which a person is writing an answer to.
 */
export function useBulkDraft(
  access: WorkspaceAccess,
  questionnaireId: string,
  answering: RefObject<number | null>,
  onProgress: (detail: QuestionnaireDetail) => void,
) {
  const queryClient = useQueryClient();
  const running = useRef<AbortController | null>(null);
  /** Positions that failed in an earlier run. They go last, so they never keep the others from their turn. */
  const failedBefore = useRef(new Set<number>());
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  useEffect(() => () => running.current?.abort(), []);

  async function run(signal: AbortSignal): Promise<BulkDraftEnd> {
    let filled = 0;
    let failed = 0;
    let failedInARow = 0;
    try {
      const suggested = await suggestAnswers(access, questionnaireId, withRequestTimeout(signal));
      let detail: QuestionnaireDetail = suggested;
      filled += suggested.filled;
      onProgress(detail);
      const positions = detail.questions.filter((question) => question.state === "open").map((question) => question.position)
        .sort((one, other) => Number(failedBefore.current.has(one)) - Number(failedBefore.current.has(other)));
      for (const [done, position] of positions.entries()) {
        setProgress({ done, total: positions.length });
        const question = isOpen(detail, position);
        if (!question || answering.current === position) continue;
        try {
          const drafted = await draftQuestion(access, questionnaireId, position, question.revision,
            withRequestTimeout(signal, DRAFTING_TIMEOUT_MS));
          detail = drafted;
          filled += drafted.filled;
          failedInARow = 0;
          failedBefore.current.delete(position);
        } catch (error) {
          if (signal.aborted || endsRun(error)) throw error;
          if (apiErrorCode(error) === "stale_revision") {
            // Someone answered this question meanwhile: their answer stays, and the rest goes on.
            detail = await readQuestionnaire(access, questionnaireId, withRequestTimeout(signal));
          } else {
            failed += 1;
            failedInARow += 1;
            failedBefore.current.add(position);
            if (failedInARow === MAX_FAILURES_IN_A_ROW) throw error;
            continue;
          }
        }
        if (signal.aborted) return { kind: "stopped" };
        onProgress(detail);
      }
      return { kind: "done", filled, failed };
    } catch (error) {
      if (signal.aborted) return { kind: "stopped" };
      if (error instanceof ApiError && apiErrorCode(error) === "drafting_not_configured") {
        const queryKey = availabilityKey(access);
        queryClient.setQueryData(queryKey, false);
        void queryClient.invalidateQueries({ queryKey, exact: true });
        return { kind: "off" };
      }
      if (apiErrorCode(error) === "collection_paused") return { kind: "paused" };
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
