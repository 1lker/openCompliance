import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { CheckTimestamp } from "../WorkspaceOverview";
import { readRecordedCoverage, type RecordedCoverage } from "./recordedCoverage";
import { collectionFailureMessage } from "./verification";

type State = { kind: "loading"; previous?: RecordedCoverage } | { kind: "error" | "unavailable" } | { kind: "ready"; result: RecordedCoverage };

const scopeLabels: Record<RecordedCoverage["scopeStatus"], string> = {
  not_configured: "Not configured", unverified: "Unverified", recorded: "Recorded",
};
const freshnessLabels: Record<RecordedCoverage["freshness"], string> = {
  unknown: "Unknown", unscheduled: "Unscheduled", current: "Current", stale: "Stale",
};

function CoverageFacts({ result, refreshing }: { result: RecordedCoverage; refreshing: boolean }) {
  const { asOf, cadence, coverage, lastVerifiedAt, freshness, repository, scopeStatus } = result;
  const last = coverage?.lastWindow;
  return (
    <MetadataList label={{ position: "top" }} aria-busy={refreshing}>
      <MetadataListItem label="Connection scope">{scopeLabels[scopeStatus]}</MetadataListItem>
      {repository && <MetadataListItem label="Repository"><Code style={{ overflowWrap: "anywhere" }}>{repository}</Code></MetadataListItem>}
      {scopeStatus !== "not_configured" && (
        <MetadataListItem label="Last verified">
          {lastVerifiedAt ? <CheckTimestamp value={lastVerifiedAt} /> : "No verification recorded."}
        </MetadataListItem>
      )}
      {coverage && (
        <>
          <MetadataListItem label="Latest collection window">
            {last ? (
              <VStack gap={1}>
                <Text as="p" weight="semibold">{last.complete ? "Complete" : "Incomplete"}</Text>
                <Text as="p">From <CheckTimestamp value={last.from} /> until <CheckTimestamp value={last.until} /> (exclusive)</Text>
                <Text as="p" type="supporting">Recorded <CheckTimestamp value={last.recordedAt} /></Text>
                {last.captured !== null ? (
                  <Text as="p">{last.captured} pull {last.captured === 1 ? "request" : "requests"} captured</Text>
                ) : <Text as="p">{collectionFailureMessage(last.reason)}</Text>}
              </VStack>
            ) : "No collection window recorded."}
          </MetadataListItem>
          <MetadataListItem label="Last complete horizon">
            {coverage.checkpoint ? <><CheckTimestamp value={coverage.checkpoint} /> (exclusive)</> : "No complete horizon recorded."}
          </MetadataListItem>
          <MetadataListItem label="Coverage freshness">{freshnessLabels[freshness]}</MetadataListItem>
          <MetadataListItem label="Collection cadence">
            {cadence ? `Every ${cadence.intervalHours} ${cadence.intervalHours === 1 ? "hour" : "hours"}` : "No enabled schedule for this scope."}
          </MetadataListItem>
          {cadence && <MetadataListItem label="Next scheduled delivery"><CheckTimestamp value={cadence.nextDueAt} /></MetadataListItem>}
        </>
      )}
      <MetadataListItem label="As of (UTC)"><CheckTimestamp value={asOf} /></MetadataListItem>
    </MetadataList>
  );
}

export default function RecordedGitHubCoverage({ access, onAccessChange }: { access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void }) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const pending = useRef<AbortController | null>(null);
  const result = state.kind === "ready" ? state.result : state.kind === "loading" ? state.previous : undefined;
  const coverage = result?.workspaceId === access.workspaceId && result.memberId === access.memberId && access.role === "operator" ? result : undefined;

  const load = useCallback((background = false) => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const signal = controller.signal;
    setState((previous) => ({ kind: "loading", previous: background
      ? previous.kind === "ready" ? previous.result : previous.kind === "loading" ? previous.previous : undefined
      : undefined }));
    void readRecordedCoverage(access, bounded(signal)).then((result) => {
      if (!signal.aborted) setState({ kind: "ready", result });
    }, (failure: unknown) => {
      if (signal.aborted) return;
      if (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))) {
        setState({ kind: "unavailable" });
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      } else setState({ kind: "error" });
    }).finally(() => { if (pending.current === controller) pending.current = null; });
  }, [access, onAccessChange]);

  useLayoutEffect(() => {
    load();
    const onVisible = () => { if (!document.hidden) load(true); };
    window.addEventListener("focus", onVisible);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      pending.current?.abort();
      window.removeEventListener("focus", onVisible);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [load]);

  return (
    <VStack as="section" aria-labelledby="recorded-github-coverage-heading" gap={3} style={{ overflowWrap: "anywhere" }}>
      <Heading level={2} id="recorded-github-coverage-heading">Recorded GitHub coverage</Heading>
      <HStack gap={3} wrap="wrap" vAlign="center">
        <Link href="/?view=github" hasUnderline>GitHub connection</Link>
        <Link href="#github-schedule-heading" hasUnderline>GitHub schedule</Link>
        <Button label={state.kind === "error" ? "Retry loading recorded coverage" : "Refresh recorded coverage"}
          variant="ghost" isLoading={state.kind === "loading"} onClick={() => load()} />
      </HStack>
      {state.kind === "loading" && !coverage && <Spinner label="Loading recorded GitHub coverage" />}
      {state.kind === "unavailable" && <Banner status="warning" role="alert" title="Recorded GitHub coverage is unavailable." />}
      {state.kind === "error" && <Banner status="error" role="alert" title="Could not load recorded GitHub coverage." />}
      {coverage && <CoverageFacts result={coverage} refreshing={state.kind === "loading"} />}
    </VStack>
  );
}
