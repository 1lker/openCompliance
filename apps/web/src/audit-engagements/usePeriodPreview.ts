import { useEffect, useMemo, useState } from "react";
import type { ApiError } from "../api";
import { isAuthError, isValidIsoDate, periodKey } from "./helpers";
import { useAsOfDate } from "./assurance";
import { previewPeriod } from "./periodTransport";
import type { PeriodRecord, RecordPeriod } from "./types";

/** The API accepts at most this many records per preview request. */
const PREVIEW_BATCH_SIZE = 50;

type Answers = { period: string; byKey: ReadonlyMap<string, RecordPeriod> };

/**
 * Period answers from the server for the given records. Answers are kept per period, and only
 * records without an answer are requested. Inside a point-in-time engagement the server judges
 * records up to and including its as-of date.
 */
export function usePeriodPreview({
  periodFrom,
  periodUntil,
  records,
  onAuthFailure,
}: {
  periodFrom: string;
  periodUntil: string;
  records: readonly PeriodRecord[];
  onAuthFailure: (error?: ApiError) => void;
}) {
  const asOfOn = useAsOfDate();
  const period = asOfOn ? `as-of/${asOfOn}` : `${periodFrom}/${periodUntil}`;
  const periodValid = asOfOn !== undefined
    || (isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil);
  const [answers, setAnswers] = useState<Answers>({ period, byKey: new Map() });
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const wanted = useMemo(
    () => JSON.stringify(records.map((record) => [periodKey(record), record])),
    [records],
  );
  const current = answers.period === period ? answers.byKey : undefined;

  useEffect(() => {
    if (!periodValid) return;
    const known = answers.period === period ? answers.byKey : new Map<string, RecordPeriod>();
    const missing = (JSON.parse(wanted) as [string, PeriodRecord][])
      .filter(([key]) => !known.has(key)).map(([, record]) => record);
    if (missing.length === 0) return;
    const controller = new AbortController();
    void (async () => {
      try {
        const merged = new Map(known);
        for (let start = 0; start < missing.length; start += PREVIEW_BATCH_SIZE) {
          const batch = missing.slice(start, start + PREVIEW_BATCH_SIZE);
          const results = await previewPeriod(
            asOfOn ? { asOfOn, records: batch } : { periodFrom, periodUntil, records: batch },
            controller.signal,
          );
          batch.forEach((record, index) => {
            const result = results[index];
            if (result) merged.set(periodKey(record), result);
          });
        }
        setFailed(false);
        setAnswers({ period, byKey: merged });
      } catch (error: unknown) {
        if (controller.signal.aborted) return;
        if (isAuthError(error)) onAuthFailure(error);
        else setFailed(true);
      }
    })();
    return () => controller.abort();
  // `answers` is read only to skip records already answered for this period.
  }, [period, periodValid, wanted, attempt]);

  return {
    periodValid,
    /** The last request failed. Answers received earlier stay available. */
    failed,
    /** Ask again for the records that still have no answer. */
    retry: () => setAttempt((count) => count + 1),
    answerFor: (record: PeriodRecord): RecordPeriod | undefined => current?.get(periodKey(record)),
  };
}
