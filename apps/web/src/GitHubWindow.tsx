import { Trans, useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "./connectors/connectorText";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { collectionRefusals } from "./connectors/CollectionNotice";
import { ApiError, apiErrorCode, errorCodeFromPayload } from "./shared/apiError";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "./shared/decoders";
import { DateText } from "./ui/DateText";
import { DateFieldPair, FixedDateField } from "./ui/forms/FormSection";
import { Actions, ContentStack, TightStack } from "./ui/layout";
import { InfoDialog } from "./ui/overlay/Dialogs";
import { CollectionResult } from "./ui/status/CollectionResult";
import type { components } from "./generated/schema";
import { repositoryTarget, RepositorySelect, type SelectedRepository } from "./github-connection/RepositorySelect";

type WindowRequest = components["schemas"]["WindowRequest"];
type WindowResult = components["schemas"]["WindowResult"];
/** Approximate manual collection budget in github_routes/window_parts.rs. */
const WINDOW_SECONDS = 45;

const sourceMessages = new Map([
  ["non_contiguous_window", "connectors.githubSchedule.startNext"],
  ["source_timeout", "connectors.runReasons.source_timeout"],
  ["source_unavailable", "connectors.runReasons.source_unavailable"],
  ["source_rate_limited", "connectors.githubSchedule.rateLimited"],
  ["source_window_limit", "connectors.githubSchedule.shorterPeriod"],
  ["source_page_limit", "connectors.githubSchedule.pageLimit"],
  ["source_scope_unavailable", "connectors.runReasons.source_scope_unavailable"],
  ["source_authentication_failed", "connectors.runReasons.source_authentication_failed"],
  ["source_coverage_incomplete", "connectors.runReasons.source_coverage_incomplete"],
]);

class BackfillScopeChangedError extends Error {
  constructor() {
    super("Backfill scope changed");
    this.name = "BackfillScopeChangedError";
  }
}

async function collectWindow(
  workspaceId: string,
  memberId: string,
  from: string,
  until: string,
  signal: AbortSignal,
  backfillRunId?: string,
  repositoryId?: string,
): Promise<WindowResult> {
  const request: WindowRequest = {
    workspaceId,
    memberId,
    from,
    until,
    ...(backfillRunId !== undefined ? { backfillRunId } : {}),
    ...(repositoryId !== undefined ? { repositoryId } : {}),
  };
  const response = await fetch("/api/connectors/github/window", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(request),
    signal,
  });
  if (!response.ok && response.status !== 409) {
    const body: unknown = await response.json().catch(() => undefined);
    throw new ApiError(response.status, errorCodeFromPayload(body));
  }

  const payload: unknown = await response.json();
  if (!isRecord(payload)) {
    throw new Error("Invalid collection result");
  }
  if (response.status === 409 && typeof payload.error === "string"
    && collectionRefusals.has(payload.error)) {
    throw new ApiError(response.status, payload.error);
  }
  if (response.status === 409 && backfillRunId !== undefined
    && payload.error === "backfill_scope_changed") {
    throw new BackfillScopeChangedError();
  }
  if ((payload.status !== "complete" && payload.status !== "incomplete")
    || (payload.checkpoint !== null && !isTimestamp(payload.checkpoint))
    || !isNonNegativeSafeInteger(payload.captured)) {
    throw new Error("Invalid collection result");
  }

  const reason = typeof payload.reason === "string" ? payload.reason : undefined;
  if (response.status === 409
    && (payload.status !== "incomplete" || reason !== "non_contiguous_window" || !payload.checkpoint)) {
    throw new Error("Invalid checkpoint conflict");
  }
  return { status: payload.status, checkpoint: payload.checkpoint, captured: payload.captured, reason };
}

function collectionError(failure: unknown) {
  const code = apiErrorCode(failure);
  const refusal = code && collectionRefusals.get(code);
  if (refusal) return refusal;
  if (failure instanceof BackfillScopeChangedError) {
    return connectorText("connectors.githubSchedule.scopeChanged");
  }
  if (failure instanceof ApiError && failure.status === 429) {
    return connectorText("connectors.githubSchedule.rateLimited");
  }
  if (failure instanceof ApiError && failure.status === 502) {
    return connectorText("connectors.githubSchedule.githubUnavailable");
  }
  return connectorText("connectors.githubSchedule.collectionFailed");
}

function exactInstant(timestamp: string): bigint | undefined {
  const milliseconds = Date.parse(timestamp);
  if (!Number.isFinite(milliseconds)) return undefined;
  const fraction = /\.(\d{1,9})(?:Z|[+-]\d{2}:\d{2})$/.exec(timestamp)?.[1] ?? "";
  return BigInt(milliseconds) * 1_000_000n + BigInt(fraction.padEnd(9, "0").slice(3));
}

function utcCutoff(value: string) {
  const cutoff = value.trim();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(cutoff)) return undefined;
  const date = new Date(cutoff);
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 19) !== cutoff.slice(0, 19)) return undefined;
  return cutoff;
}

export default function GitHubWindow({
  workspaceId,
  memberId,
  signal,
  blocked = false,
  repositories = [],
  onAccessFailure,
  onHealthChanged,
  backfill,
  dialog,
}: {
  workspaceId: string;
  memberId: string;
  signal: AbortSignal;
  blocked?: boolean;
  /** The selected repositories a date window can be collected from. A backfill belongs to one run's repository. */
  repositories?: SelectedRepository[];
  onAccessFailure: (error: unknown) => boolean | Promise<boolean>;
  onHealthChanged?: () => void;
  backfill?: { runId: string; from: string; until: string; repositoryId?: string };
  /** Keep the same dialog mounted while its repository list loads or retries. */
  dialog?: { title: string; onClose: () => void; placeholder?: ReactNode };
}) {
  const { t } = useTranslation("evidence-connectors");
  const [chosen, setChosen] = useState("");
  const [from, setFrom] = useState<ISODateString>();
  const [until, setUntil] = useState<ISODateString>();
  const [cutoff, setCutoff] = useState("");
  const [startCheckpoint, setStartCheckpoint] = useState<string>();
  const [result, setResult] = useState<WindowResult>();
  /** Start of the window the result answers, to tell whether its checkpoint moved past it. */
  const [resultStart, setResultStart] = useState<string>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const formId = useId();
  const feedback = useRef<HTMLDivElement>(null);
  const fromField = useRef<HTMLInputElement>(null);
  const untilField = useRef<HTMLInputElement>(null);
  const focusNext = useRef<"from" | "until" | null>(null);
  const restoreFocus = useRef<HTMLElement | null>(null);
  const lifetime = useRef<AbortController | null>(null);
  const headingId = useId();
  const isDialog = Boolean(dialog);
  const focusCutoff = backfill !== undefined;
  const fixedStart = startCheckpoint ?? backfill?.from;
  const start = fixedStart ?? (from ? `${from}T00:00:00Z` : undefined);
  const end = backfill ? utcCutoff(cutoff) : until ? `${until}T00:00:00Z` : undefined;
  const startInstant = start && exactInstant(start);
  const endInstant = end && exactInstant(end);
  const originalEnd = backfill && exactInstant(backfill.until);
  const valid = typeof startInstant === "bigint" && typeof endInstant === "bigint"
    && startInstant < endInstant && endInstant <= BigInt(Date.now()) * 1_000_000n
    && (!backfill || (typeof originalEnd === "bigint" && endInstant < originalEnd));
  const repositoryId = backfill ? backfill.repositoryId : repositoryTarget(repositories, chosen);
  const choosing = !backfill && repositories.length > 1;
  const today = new Date().toISOString().slice(0, 10) as ISODateString;

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    if (focusCutoff) untilField.current?.focus();
    return () => controller.abort();
  }, [focusCutoff]);

  useEffect(() => {
    if (busy || !restoreFocus.current) return;
    const target = restoreFocus.current;
    restoreFocus.current = null;
    if (target.isConnected && (document.activeElement === null || document.activeElement === document.body)) {
      target.focus();
    }
  }, [busy]);

  useLayoutEffect(() => {
    if (!focusNext.current) return;
    const field = focusNext.current === "from" ? fromField : untilField;
    focusNext.current = null;
    field.current?.focus();
  }, [startCheckpoint]);

  useLayoutEffect(() => {
    if (isDialog && (result || busy || error)) feedback.current?.scrollIntoView({ block: "nearest" });
  }, [isDialog, result, busy, error]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const localSignal = lifetime.current?.signal;
    if (!localSignal || signal.aborted || localSignal.aborted || submitting.current || !start || !end || !valid || blocked
      || (choosing && repositoryId === undefined)) return;
    const requestSignal = AbortSignal.any([signal, localSignal]);
    restoreFocus.current = document.activeElement instanceof HTMLElement
      && (event.currentTarget.contains(document.activeElement)
        || (document.activeElement instanceof HTMLButtonElement && document.activeElement.form === event.currentTarget))
      ? document.activeElement
      : null;
    submitting.current = true;
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      const result = await collectWindow(workspaceId, memberId, start, end, requestSignal, backfill?.runId, repositoryId);
      if (!requestSignal.aborted) {
        setResult(result);
        setResultStart(start);
        if (result.reason !== "non_contiguous_window") onHealthChanged?.();
      }
    } catch (failure) {
      if (!requestSignal.aborted && !(await onAccessFailure(failure)) && !requestSignal.aborted) {
        setError(collectionError(failure));
        if (!(failure instanceof BackfillScopeChangedError) && !(failure instanceof ApiError && failure.status === 409)) {
          onHealthChanged?.();
        }
      }
    } finally {
      submitting.current = false;
      if (!requestSignal.aborted) setBusy(false);
    }
  }

  const title = backfill ? t("connectors.githubSchedule.backfill") : t("connectors.githubSchedule.dateCollection");
  const collect = (
    <Button
      form={formId}
      type="submit"
      label={backfill ? t("connectors.githubSchedule.collectBackfill") : t("connectors.githubSchedule.collectDates")}
      variant={dialog || backfill ? "primary" : "secondary"}
      isLoading={busy}
      isDisabled={!valid || blocked || (choosing && repositoryId === undefined)}
    />
  );
  const startField = fixedStart ? (
    <FixedDateField
      label={startCheckpoint ? t("connectors.githubSchedule.fromCheckpoint") : t("connectors.githubSchedule.fromRun")}
      value={fixedStart}
      action={startCheckpoint && (
        <Actions stretchBelow="narrow">
          <Button label={backfill ? t("connectors.githubSchedule.useStart") : t("connectors.githubSchedule.chooseStart")}
            variant="secondary" isDisabled={busy} onClick={() => {
              focusNext.current = backfill ? "until" : "from";
              setStartCheckpoint(undefined);
            }} />
        </Actions>
      )}
    />
  ) : (
    <DateInput label={t("connectors.githubSchedule.fromDate")} presentation="native" value={from}
      labelTooltip={t("connectors.githubSchedule.midnight")}
      ref={fromField} max={today} onChange={setFrom} isDisabled={busy} />
  );
  const endField = backfill ? (
    <TextInput label={t("connectors.githubSchedule.cutoff")} type="text" ref={untilField}
      labelTooltip={t("connectors.githubSchedule.format")}
      value={cutoff} onChange={setCutoff} isDisabled={busy} isRequired
      status={cutoff.trim() && !valid ? { type: "error", message: t("connectors.githubSchedule.invalidCutoff") } : undefined} />
  ) : (
    <DateInput label={t("connectors.githubSchedule.untilDate")} presentation="native" value={until}
      labelTooltip={t("connectors.githubSchedule.midnight")}
      ref={untilField} max={today} onChange={setUntil} isDisabled={busy}
      status={start && end && !valid ? { type: "error", message: t("connectors.githubSchedule.invalidEnd") } : undefined} />
  );
  const form = (
    <form id={formId} onSubmit={(event) => void submit(event)}
      aria-label={dialog?.title} aria-labelledby={dialog ? undefined : headingId}>
      <ContentStack>
        {!dialog && <Heading level={backfill ? 3 : 2} id={headingId}>{title}</Heading>}
        {error && (
          <ContentStack containerRef={feedback}>
            <Banner status="error" role="alert" collapsible={false} title={error} />
          </ContentStack>
        )}
        {backfill && (
          <TightStack>
            <Text as="p" color="secondary">{t("connectors.githubSchedule.backfillHint")}</Text>
            <Text as="p" color="secondary"><Trans ns="evidence-connectors" i18nKey="connectors.githubSchedule.cutoffBefore"
              components={{ date: <DateText value={backfill.until} withTime /> }} /></Text>
          </TightStack>
        )}
        <FormLayout defaultOptionality="required">
          {choosing && (
            <RepositorySelect selected={repositories} value={chosen} isDisabled={busy} onChange={(id) => {
              setChosen(id);
              setStartCheckpoint(undefined);
              setResult(undefined);
              setError("");
            }} />
          )}
          {backfill ? <>{startField}{endField}</> : <DateFieldPair>{startField}{endField}</DateFieldPair>}
        </FormLayout>
        {!dialog && <Actions stretchBelow="narrow">{collect}</Actions>}
        {(busy || result) && (
          <ContentStack role="status" containerRef={feedback}>
            {busy ? (
              <Text as="p" color="secondary">{t("connectors.githubSchedule.collecting", { seconds: WINDOW_SECONDS })}</Text>
            ) : result && (
              <WindowResultSummary result={result} onUseCheckpoint={(checkpoint) => {
                focusNext.current = "until";
                setStartCheckpoint(checkpoint);
              }} start={start} requestedStart={resultStart} />
            )}
          </ContentStack>
        )}
      </ContentStack>
    </form>
  );

  if (!dialog) return form;
  return (
    <InfoDialog title={dialog.title} onClose={dialog.onClose}
      subtitle={dialog.placeholder ? undefined : t("connectors.githubSchedule.windowHint")}
      primaryAction={dialog.placeholder ? undefined : collect}>
      {dialog.placeholder ?? form}
    </InfoDialog>
  );
}

function WindowResultSummary({ result, start, requestedStart, onUseCheckpoint }: {
  result: WindowResult;
  /** The start the form would send now. */
  start?: string;
  /** The start this result was collected from. */
  requestedStart?: string;
  onUseCheckpoint: (checkpoint: string) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { checkpoint, captured, reason, status } = result;
  const explanation = reason && sourceMessages.get(reason);
  const checkpointInstant = checkpoint ? exactInstant(checkpoint) : undefined;
  const requestedInstant = requestedStart ? exactInstant(requestedStart) : undefined;
  // A run can reach its time limit before recording anything; its old checkpoint is then no progress.
  const advanced = checkpointInstant !== undefined && requestedInstant !== undefined && checkpointInstant > requestedInstant;
  const isCurrentStart = checkpointInstant !== undefined && start !== undefined && checkpointInstant === exactInstant(start);
  const message = reason === "run_budget_reached"
    ? t(advanced ? "connectors.githubSchedule.continueFromCheckpoint" : "connectors.githubSchedule.timeLimit")
    : explanation ? t(explanation) : undefined;
  return (
    <CollectionResult
      status={reason === "non_contiguous_window" ? "conflict" : status}
      title={status === "complete" ? t("connectors.githubSchedule.complete") : t("connectors.githubSchedule.incomplete")}
      help={t("connectors.githubSchedule.coverageHint")}
      reason={message}
      facts={[
        {
          label: t("connectors.githubSchedule.captured"),
          value: t("connectors.githubSchedule.pullCount", { count: captured, amount: connectorCount(captured) }),
        },
        {
          label: t("connectors.githubSchedule.checkpoint"),
          value: checkpoint ? <DateText value={checkpoint} withTime /> : t("providers.common.notSet"),
        },
      ]}
      action={checkpoint && !isCurrentStart && (
        <Actions stretchBelow="narrow">
          <Button label={t("connectors.githubSchedule.useCheckpoint")} variant="secondary"
            onClick={() => onUseCheckpoint(checkpoint)} />
        </Actions>
      )}
    />
  );
}
