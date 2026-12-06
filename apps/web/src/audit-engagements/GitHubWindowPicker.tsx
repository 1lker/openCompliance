import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { bounded, useScopeRecords } from "../program-scope/useScopeRecords";
import { CheckTimestamp } from "../WorkspaceOverview";
import GitHubWindowFacts from "./GitHubWindowFacts";
import { listCollectionWindows, loadWindowCandidates, windowFits, type CollectionWindow, type SampleCheck, type WindowCandidate, type WindowSample } from "./githubWindowTransport";
import { isAuthError, isRecord, sameAccess } from "./helpers";
import { loadOperatorCheckReview } from "./transport";

type PickerProps = {
  access: WorkspaceAccess;
  /** Absent for a point-in-time engagement: a window may start any time before its as-of date. */
  periodFrom: string | undefined;
  periodUntil: string;
  existingChecks?: SampleCheck[];
  disabled: boolean;
  pinLabel: string;
  canPin: (samples: WindowSample["samples"]) => boolean;
  onPin: (sample: WindowSample) => void;
  onResolveCheckTitle?: (selection: SampleCheck, title: string) => void;
  onAuthFailure: (error?: ApiError) => void;
};

function WindowPreview({ window, access, periodFrom, periodUntil, existingChecks, disabled, pinLabel, canPin, onPin, onResolveCheckTitle, onAuthFailure }: PickerProps & {
  window: CollectionWindow;
}) {
  const narrow = useIsNarrow();
  const [candidates, setCandidates] = useState<WindowCandidate[]>();
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);
  const [error, setError] = useState("");
  const [sampleError, setSampleError] = useState("");
  const [samples, setSamples] = useState<WindowSample["samples"]>([]);
  const [resolving, setResolving] = useState<string>();
  const lifetime = useRef<AbortController | null>(null);
  const pendingSample = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const withinPeriod = windowFits(window, periodFrom, periodUntil);
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    const signal = controller.signal;
    pendingSample.current = false;
    setCandidates(undefined);
    setResolving(undefined);
    setLoading(true);
    setError("");
    void loadWindowCandidates(access, window, bounded(signal)).then(
      (items) => { if (!signal.aborted) setCandidates(items); },
      (failure: unknown) => {
        if (signal.aborted) return;
        if (failure instanceof ControlScopeError || isAuthError(failure)) {
          setCandidates(undefined);
          setSamples([]);
          onAuthFailure(isAuthError(failure) ? failure : undefined);
        } else {
          setError("Could not load this collection window.");
        }
      },
    ).finally(() => { if (!signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [access, attempt, onAuthFailure, window]);

  async function select(candidate: WindowCandidate, existing?: SampleCheck) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || disabled || !withinPeriod || pendingSample.current) return;
    pendingSample.current = true;
    setSampleError("");
    setResolving(candidate.checkId);
    try {
      let digest = existing?.evidenceRevisionDigest;
      let resolvedTitle: string | undefined;
      if (!digest && !existingChecks) {
        const review = await loadOperatorCheckReview(candidate.checkId, bounded(signal));
        if (signal.aborted) return;
        if (!sameAccess(access, review)) {
          onAuthFailure();
          return;
        }
        digest = review.evidenceRevisionDigest;
        if (isRecord(review.evidence) && typeof review.evidence.title === "string" && review.evidence.title.trim()) {
          resolvedTitle = review.evidence.title;
        }
      }
      if (!digest) return;
      const next = [...samples.filter((sample) => sample.checkId !== candidate.checkId),
        { checkId: candidate.checkId, evidenceRevisionDigest: digest }];
      if (!canPin(next)) {
        setSampleError("At most 50 selections can be included in one engagement.");
        return;
      }
      if (resolvedTitle) {
        onResolveCheckTitle?.({ kind: "check", checkId: candidate.checkId, evidenceRevisionDigest: digest }, resolvedTitle);
      }
      setSamples(next);
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) onAuthFailure(failure);
      else setSampleError("Could not load the exact evidence revision. Try again.");
    } finally {
      if (!signal.aborted) {
        pendingSample.current = false;
        setResolving(undefined);
      }
    }
  }

  const options = candidates?.flatMap<{ candidate: WindowCandidate; check?: SampleCheck }>((candidate) => existingChecks
    ? existingChecks.filter((check) => check.checkId === candidate.checkId).map((check) => ({ candidate, check }))
    : [{ candidate, check: undefined }]) ?? [];
  const canConfirm = !loading && !error && candidates !== undefined && withinPeriod && (window.populationCount === 0 || samples.length > 0)
    && canPin(samples) && !disabled && !resolving;

  return (
    <>
      <Divider />
      <VStack as="section" aria-labelledby="collection-window-preview-heading" gap={3}>
        <Heading level={3} accessibilityLevel={3} id="collection-window-preview-heading" ref={heading} tabIndex={-1}>
          Collection window preview
        </Heading>
        <GitHubWindowFacts window={window} sampled={samples.length} />
        {!withinPeriod && <Banner status="warning" title="The complete window must fit within the engagement’s UTC dates." />}
        {loading && <Spinner label="Loading collection window" />}
        {error && <Banner status="error" role="alert" title={error}
          endContent={<Button type="button" label="Retry" variant="secondary" onClick={() => setAttempt((value) => value + 1)} />} />}
        {candidates && window.populationCount > 0 && !options.length && (
          <Text as="p" type="supporting" color="secondary">None of the window’s checks were selected in this engagement.</Text>
        )}
        {options.length > 0 && (
          <List aria-label="Window sample candidates" density="compact" hasDividers edge="flush">
            {options.map(({ candidate, check }) => {
              const pin = samples.find((sample) => sample.checkId === candidate.checkId);
              const picked = pin !== undefined && (!check || pin.evidenceRevisionDigest === check.evidenceRevisionDigest);
              const action = `${picked ? "Remove" : "Select"} PR #${candidate.pullRequest}`;
              return (
                <ListItem key={`${candidate.checkId}:${check?.evidenceRevisionDigest ?? ""}`}
                  label={<Text weight="semibold">PR #{candidate.pullRequest}</Text>} description={(
                    <VStack gap={2} hAlign={narrow ? "stretch" : "start"}>
                      <Button type="button" label={action} variant="secondary"
                        isLoading={resolving === candidate.checkId} isDisabled={disabled || !withinPeriod || Boolean(resolving)}
                        width={narrow ? "100%" : undefined} onClick={() => {
                          if (picked) setSamples((previous) => previous.filter((sample) => sample.checkId !== candidate.checkId));
                          else void select(candidate, check);
                        }} />
                    </VStack>
                  )} />
              );
            })}
          </List>
        )}
        {sampleError && <Banner status="error" role="alert" title={sampleError} />}
        <VStack hAlign={narrow ? "stretch" : "start"}>
          <Button type="button" label={pinLabel} variant="secondary" width={narrow ? "100%" : undefined} isDisabled={!canConfirm}
            onClick={() => { if (canConfirm) onPin({ window, samples }); }} />
        </VStack>
      </VStack>
    </>
  );
}

export default function GitHubWindowPicker(props: PickerProps) {
  const narrow = useIsNarrow();
  const { access, disabled, onAuthFailure } = props;
  const [windowId, setWindowId] = useState<string>();
  const read = useCallback((before: string | null, signal: AbortSignal) => listCollectionWindows(access, before, signal), [access]);
  const reject = useCallback((failure: unknown) => onAuthFailure(failure instanceof ApiError && failure.status !== 404 ? failure : undefined), [onAuthFailure]);
  const catalogue = useScopeRecords(read, reject);
  const selectedWindow = catalogue.page?.items.find(({ collectionRunId }) => collectionRunId === windowId);
  const cursor = catalogue.page?.nextBefore ?? null;

  return (
    <VStack gap={3}>
      {catalogue.page?.items.length ? (
        <List aria-label="Collection windows" hasDividers density="compact" edge="flush">
          {catalogue.page.items.map((window) => (
            <ListItem key={window.collectionRunId} label={<Text weight="semibold">Collection run {window.collectionRunId}</Text>} description={(
              <VStack gap={2} hAlign={narrow ? "stretch" : "start"}>
                <Text type="supporting" color="secondary"><CheckTimestamp value={window.windowFrom} /> to <CheckTimestamp value={window.windowUntil} /> (exclusive)</Text>
                <Text type="supporting" color="secondary">{window.populationCount} pull {window.populationCount === 1 ? "request" : "requests"}</Text>
                <Button type="button" label={`Review collection window ${window.collectionRunId}`} variant="secondary" isDisabled={disabled}
                  aria-current={window.collectionRunId === windowId ? "true" : undefined}
                  width={narrow ? "100%" : undefined} onClick={() => setWindowId(window.collectionRunId)} />
              </VStack>
            )} />
          ))}
        </List>
      ) : catalogue.page && <Text as="p" color="secondary">No completed collection windows are available.</Text>}
      <ScopePageActions label="collection windows" status={catalogue.status} hasOlder={cursor !== null}
        disabled={disabled} load={() => void catalogue.load(cursor)} />
      {selectedWindow && <WindowPreview key={selectedWindow.collectionRunId} window={selectedWindow} {...props} />}
    </VStack>
  );
}
