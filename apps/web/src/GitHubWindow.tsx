import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState, type FormEvent } from "react";
import { ApiError } from "./api";
import type { components } from "./generated/schema";

type WindowRequest = components["schemas"]["WindowRequest"];
type WindowResult = components["schemas"]["WindowResult"];
const sourceMessages = new Map([
  ["source_rate_limited", "GitHub rate limited collection. Try again later."],
  ["source_window_limit", "This window exceeded the pull request limit. Choose a shorter period."],
  ["source_page_limit", "GitHub comparison pagination reached its limit."],
  ["source_scope_unavailable", "GitHub denied a permission needed for collection."],
  ["source_authentication_failed", "GitHub App authentication failed."],
  ["source_coverage_incomplete", "GitHub returned incomplete source data."],
]);

async function collectWindow(
  workspaceId: string,
  from: string,
  until: string,
  signal: AbortSignal,
): Promise<WindowResult> {
  const request: WindowRequest = { workspaceId, from, until };
  const response = await fetch("/api/connectors/github/window", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(request),
    signal,
  });
  if (!response.ok && response.status !== 409) throw new ApiError(response.status);

  const payload: unknown = await response.json();
  if (typeof payload !== "object" || payload === null
    || !("status" in payload) || (payload.status !== "complete" && payload.status !== "incomplete")
    || !("checkpoint" in payload) || (payload.checkpoint !== null
      && (typeof payload.checkpoint !== "string" || !Number.isFinite(Date.parse(payload.checkpoint))))
    || !("captured" in payload) || typeof payload.captured !== "number"
    || !Number.isSafeInteger(payload.captured) || payload.captured < 0) {
    throw new Error("Invalid collection result");
  }

  const reason = "reason" in payload && typeof payload.reason === "string" ? payload.reason : undefined;
  if (response.status === 409
    && (payload.status !== "incomplete" || reason !== "non_contiguous_window" || !payload.checkpoint)) {
    throw new Error("Invalid checkpoint conflict");
  }
  return { status: payload.status, checkpoint: payload.checkpoint, captured: payload.captured, reason };
}

function collectionError(failure: unknown) {
  if (failure instanceof ApiError && failure.status === 429) {
    return "GitHub rate limited collection. Try again later.";
  }
  if (failure instanceof ApiError && failure.status === 502) {
    return "GitHub is unavailable. Try again later.";
  }
  return "Could not collect this window. Try again.";
}

export default function GitHubWindow({
  workspaceId,
  signal,
  onAccessFailure,
}: {
  workspaceId: string;
  signal: AbortSignal;
  onAccessFailure: (error: unknown) => boolean;
}) {
  const [from, setFrom] = useState<ISODateString>();
  const [until, setUntil] = useState<ISODateString>();
  const [startCheckpoint, setStartCheckpoint] = useState<string>();
  const [result, setResult] = useState<WindowResult>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const untilField = useRef<HTMLInputElement>(null);
  const start = startCheckpoint ?? (from ? `${from}T00:00:00Z` : undefined);
  const end = until ? `${until}T00:00:00Z` : undefined;
  const valid = start && end && Date.parse(start) < Date.parse(end) && Date.parse(end) <= Date.now();
  const today = new Date().toISOString().slice(0, 10) as ISODateString;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (signal.aborted || submitting.current || !start || !end || !valid) return;
    submitting.current = true;
    setBusy(true);
    setError("");
    setResult(undefined);
    try {
      const result = await collectWindow(workspaceId, start, end, signal);
      if (!signal.aborted) setResult(result);
    } catch (failure) {
      if (!signal.aborted && !onAccessFailure(failure)) setError(collectionError(failure));
    } finally {
      submitting.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  const incomplete = result?.status === "incomplete";
  const conflict = result?.reason === "non_contiguous_window";
  const explanation = result?.reason ? sourceMessages.get(result.reason) : undefined;
  return (
    <form onSubmit={(event) => void submit(event)} aria-labelledby="github-window-heading">
      <VStack gap={4}>
        <Heading level={2} id="github-window-heading">Date-window collection</Heading>
        <Text as="p" color="secondary">Calendar dates use midnight UTC.</Text>
        {startCheckpoint ? (
          <VStack gap={2} hAlign="start">
            <Text type="label" weight="semibold">From checkpoint (UTC, inclusive)</Text>
            <time dateTime={startCheckpoint}>{startCheckpoint}</time>
            <Button label="Choose a start date" variant="ghost" size="sm" isDisabled={busy}
              onClick={() => setStartCheckpoint(undefined)} />
          </VStack>
        ) : (
          <DateInput label="From date (UTC, inclusive)" presentation="native" value={from}
            max={today} onChange={setFrom} isRequired isDisabled={busy} />
        )}
        <DateInput label="Until date (UTC, exclusive)" presentation="native" value={until}
          ref={untilField} max={today} onChange={setUntil} isRequired isDisabled={busy} />
        {start && end && !valid && (
          <Text as="p" color="secondary">Choose a later end date through today in UTC.</Text>
        )}
        {error && <Text as="p" role="alert">{error}</Text>}
        <Button type="submit" label="Collect date window" isLoading={busy} isDisabled={!valid} />
        {result && (
          <VStack gap={2} role="status" hAlign="start">
            <Text as="p" weight="semibold">
              {conflict ? "Start the next window at the checkpoint."
                : incomplete ? "Collection incomplete" : "Collection complete"}
            </Text>
            <Text as="p">{result.captured} {result.captured === 1 ? "pull request" : "pull requests"} captured.</Text>
            {result.checkpoint ? (
              <Text as="p">
                {incomplete ? "Checkpoint stays at " : "Checkpoint is at "}
                <time dateTime={result.checkpoint}>{result.checkpoint}</time>.
              </Text>
            ) : (
              <Text as="p">Checkpoint remains unset.</Text>
            )}
            {incomplete && !conflict && (
              <Text as="p" color="secondary">Collection status describes source coverage. Check outcomes are evaluated separately.</Text>
            )}
            {explanation && <Text as="p" color="secondary">{explanation}</Text>}
            {result.checkpoint && (
              <Button label="Use checkpoint as start" variant="secondary" size="sm"
                onClick={() => {
                  setStartCheckpoint(result.checkpoint ?? undefined);
                  untilField.current?.focus();
                }} />
            )}
          </VStack>
        )}
      </VStack>
    </form>
  );
}
