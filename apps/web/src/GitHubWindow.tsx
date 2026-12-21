import { Trans, useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "./connectors/connectorText";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { collectionRefusals } from "./connectors/CollectionNotice";
import { ApiError, apiErrorCode, errorCodeFromPayload } from "./shared/apiError";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "./shared/decoders";
import { DateText } from "./ui/DateText";
import { Actions, ContentStack, Facts, FormRow, Notice, TightStack } from "./ui/layout";
import type { components } from "./generated/schema";
import { repositoryTarget, RepositorySelect, type SelectedRepository } from "./github-connection/RepositorySelect";

type WindowRequest = components["schemas"]["WindowRequest"];
type WindowResult = components["schemas"]["WindowResult"];
const sourceMessages = new Map([
  ["source_rate_limited", "connectors.githubSchedule.rateLimited"],
  ["source_window_limit", "connectors.githubSchedule.shorterPeriod"],
  ["run_budget_reached", "connectors.githubSchedule.continueFromCheckpoint"],
  ["source_page_limit", "connectors.runReasons.source_page_limit"],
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
  isDialog = false,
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
  /** In a dialog the window is the one thing to do, so collecting is the primary action. */
  isDialog?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [chosen, setChosen] = useState("");
  const [from, setFrom] = useState<ISODateString>();
  const [until, setUntil] = useState<ISODateString>();
  const [cutoff, setCutoff] = useState("");
  const [startCheckpoint, setStartCheckpoint] = useState<string>();
  const [result, setResult] = useState<WindowResult>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const untilField = useRef<HTMLInputElement>(null);
  const restoreFocus = useRef<HTMLElement | null>(null);
  const lifetime = useRef<AbortController | null>(null);
  const headingId = useId();
  const focusCutoff = backfill !== undefined;
  const start = startCheckpoint ?? (backfill ? backfill.from : from ? `${from}T00:00:00Z` : undefined);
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

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const localSignal = lifetime.current?.signal;
    if (!localSignal || signal.aborted || localSignal.aborted || submitting.current || !start || !end || !valid || blocked
      || (choosing && repositoryId === undefined)) return;
    const requestSignal = AbortSignal.any([signal, localSignal]);
    restoreFocus.current = document.activeElement instanceof HTMLElement
      && event.currentTarget.contains(document.activeElement)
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

  const incomplete = result?.status === "incomplete";
  const conflict = result?.reason === "non_contiguous_window";
  const explanation = result?.reason ? sourceMessages.get(result.reason) : undefined;
  // Continues from where the result left off: the next window starts at its checkpoint.
  const useCheckpoint = result?.checkpoint ? (
    <Button label={t("connectors.githubSchedule.useCheckpoint")} variant="secondary"
      onClick={() => {
        setStartCheckpoint(result.checkpoint ?? undefined);
        untilField.current?.focus();
      }} />
  ) : undefined;
  return (
    <form onSubmit={(event) => void submit(event)} aria-labelledby={headingId}>
      <ContentStack>
        <Heading level={backfill ? 3 : 2} id={headingId}>
          {backfill ? t("connectors.githubSchedule.backfill") : t("connectors.githubSchedule.dateCollection")}
        </Heading>
        {backfill ? (
          <>
            <Text as="p" color="secondary">{t("connectors.githubSchedule.backfillHint")}</Text>
            <Text as="p" color="secondary"><Trans ns="evidence-connectors" i18nKey="connectors.githubSchedule.cutoffBefore"
              components={{ date: <DateText value={backfill.until} withTime /> }} /></Text>
          </>
        ) : null}
        {!backfill && <RepositorySelect selected={repositories} value={chosen} onChange={setChosen} isDisabled={busy} />}
        {!backfill && !startCheckpoint ? (
          <FormRow>
            <DateInput label={t("connectors.githubSchedule.fromDate")} presentation="native" value={from}
              labelTooltip={t("connectors.githubSchedule.midnight")}
              max={today} onChange={setFrom} isDisabled={busy} />
            <DateInput label={t("connectors.githubSchedule.untilDate")} presentation="native" value={until}
              labelTooltip={t("connectors.githubSchedule.midnight")}
              ref={untilField} max={today} onChange={setUntil} isDisabled={busy}
              status={start && end && !valid ? { type: "error", message: t("connectors.githubSchedule.invalidEnd") } : undefined} />
          </FormRow>
        ) : (
          <>
            <TightStack>
              <Text type="label">
                {startCheckpoint ? t("connectors.githubSchedule.fromCheckpoint") : t("connectors.githubSchedule.fromRun")}
              </Text>
              {start && <DateText value={start} withTime />}
              {startCheckpoint && (
                <Actions>
                  <Button label={backfill ? t("connectors.githubSchedule.useStart") : t("connectors.githubSchedule.chooseStart")}
                    variant="ghost" isDisabled={busy} onClick={() => setStartCheckpoint(undefined)} />
                </Actions>
              )}
            </TightStack>
            {backfill ? (
              <TextInput label={t("connectors.githubSchedule.cutoff")} type="text" ref={untilField}
                labelTooltip={t("connectors.githubSchedule.format")}
                value={cutoff} onChange={setCutoff} isDisabled={busy} isRequired />
            ) : (
              <DateInput label={t("connectors.githubSchedule.untilDate")} presentation="native" value={until}
                labelTooltip={t("connectors.githubSchedule.midnight")}
                ref={untilField} max={today} onChange={setUntil} isDisabled={busy}
                status={start && end && !valid ? { type: "error", message: t("connectors.githubSchedule.invalidEnd") } : undefined} />
            )}
          </>
        )}
        {backfill && start && cutoff.trim() && !valid && (
          <Text as="p" color="secondary">{t("connectors.githubSchedule.invalidCutoff")}</Text>
        )}
        {error && <Banner status="error" role="alert" title={error} />}
        {backfill ? (
          <Button
            type="submit"
            label={t("connectors.githubSchedule.collectBackfill")}
            isLoading={busy}
            isDisabled={!valid || blocked || (choosing && repositoryId === undefined)}
          />
        ) : (
          <Actions stretchBelow="narrow">
            <Button
              type="submit"
              label={t("connectors.githubSchedule.collectDates")}
              variant={isDialog ? "primary" : "secondary"}
              isLoading={busy}
              isDisabled={!valid || blocked || (choosing && repositoryId === undefined)}
            />
          </Actions>
        )}
        {result && (
          <ContentStack role="status">
            {conflict ? (
              <Notice status="info" announcement="none" title={t("connectors.githubSchedule.startNext")}
                action={useCheckpoint} />
            ) : incomplete ? (
              <Notice status="warning" announcement="none" title={t("connectors.githubSchedule.incomplete")}
                description={explanation ? t(explanation) : undefined} action={useCheckpoint} />
            ) : (
              <Text type="label">{t("connectors.githubSchedule.complete")}</Text>
            )}
            <Facts placement="page" items={[
              { label: t("providers.github.pullRequests"), value: connectorCount(result.captured) },
              {
                label: t("providers.github.checkpoint"),
                value: result.checkpoint ? <DateText value={result.checkpoint} withTime /> : t("providers.common.notSet"),
              },
            ]} />
            {incomplete && !conflict && (
              <Text as="p" type="supporting" color="secondary">{t("connectors.githubSchedule.coverageHint")}</Text>
            )}
            {!incomplete && !conflict && useCheckpoint && <Actions>{useCheckpoint}</Actions>}
          </ContentStack>
        )}
      </ContentStack>
    </form>
  );
}
