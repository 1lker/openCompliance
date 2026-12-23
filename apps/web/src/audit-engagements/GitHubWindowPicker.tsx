import { translate, inlineCount } from "../i18n/auditEngagements";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { sameMemberScope } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { Actions, ContentStack, PageFailure, Rows, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { CheckTimestamp } from "../WorkspaceOverview";
import GitHubWindowFacts from "./GitHubWindowFacts";
import { listCollectionWindows, loadWindowCandidates, windowFits, type CollectionWindow, type SampleCheck, type WindowCandidate, type WindowSample } from "./githubWindowTransport";
import { loadOperatorCheckReview } from "./transport";
import { MAX_ENGAGEMENT_SELECTIONS } from "./types";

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
  const { t: auditT } = useTranslation("audit-engagements");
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
    void loadWindowCandidates(access, window, withRequestTimeout(signal)).then(
      (items) => { if (!signal.aborted) setCandidates(items); },
      (failure: unknown) => {
        if (signal.aborted) return;
        if (failure instanceof ControlScopeError || isAuthError(failure)) {
          setCandidates(undefined);
          setSamples([]);
          onAuthFailure(isAuthError(failure) ? failure : undefined);
        } else {
          setError(translate("couldNotLoadThisCollectionWindow"));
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
        const review = await loadOperatorCheckReview(candidate.checkId, withRequestTimeout(signal));
        if (signal.aborted) return;
        if (!sameMemberScope(access, review)) {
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
        setSampleError(auditT("atMostLimitSelectionsCanBeIncludedInOne", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) }));
        return;
      }
      if (resolvedTitle) {
        onResolveCheckTitle?.({ kind: "check", checkId: candidate.checkId, evidenceRevisionDigest: digest }, resolvedTitle);
      }
      setSamples(next);
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure)) onAuthFailure(failure);
      else setSampleError(auditT("couldNotLoadTheExactEvidenceRevisionTryAgain"));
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
  // A check already in the engagement brings its revision; any other is read, which not every role may do.
  const opensChecks = existingChecks !== undefined || !lacksViewCapability(access, "evidence");
  const canConfirm = !loading && !error && candidates !== undefined && withinPeriod && (window.populationCount === 0 || samples.length > 0)
    && canPin(samples) && !disabled && !resolving;

  return (
    <>
      <Divider />
      <ContentStack as="section" aria-labelledby="collection-window-preview-heading">
        <Heading level={3} accessibilityLevel={3} id="collection-window-preview-heading" ref={heading} tabIndex={-1}>{auditT("collectionWindowPreview")}</Heading>
        <GitHubWindowFacts window={window} sampled={samples.length} />
        {!withinPeriod && <Banner status="warning" title={auditT("theCompleteWindowMustFitWithinTheEngagementS")} />}
        {loading && <RegionSkeleton label={auditT("loadingCollectionWindow")} rows={3} />}
        {error && (
          <PageFailure
            kind="load"
            title={error}
            onRetry={() => setAttempt((value) => value + 1)}
          />
        )}
        {candidates && window.populationCount > 0 && !options.length && (
          <Text as="p" color="secondary">{auditT("noneOfTheWindowSChecksWereSelectedIn")}</Text>
        )}
        {options.length > 0 && !opensChecks && <Text as="p" id="window-checks-unavailable" color="secondary">{auditT("yourRoleCannotOpenChecksSoItCannotAdd")}</Text>}
        {options.length > 0 && (
          <Rows kind="log" aria-label={auditT("windowSampleCandidates")}>
            {options.map(({ candidate, check }) => {
              const pin = samples.find((sample) => sample.checkId === candidate.checkId);
              const picked = pin !== undefined && (!check || pin.evidenceRevisionDigest === check.evidenceRevisionDigest);
              const action = auditT("valuePRPullRequest", { value: picked ? translate("remove") : translate("select"), pullRequest: candidate.pullRequest });
              return (
                <ListItem key={`${candidate.checkId}:${check?.evidenceRevisionDigest ?? ""}`}
                  label={<Text weight="semibold">{auditT("pr")}{candidate.pullRequest}</Text>} description={(
                    <Actions stretchBelow="narrow">
                      <Button type="button" label={action} variant="secondary"
                        isLoading={resolving === candidate.checkId} isDisabled={disabled || !opensChecks || !withinPeriod || Boolean(resolving)}
                        aria-describedby={opensChecks ? undefined : "window-checks-unavailable"}
                        onClick={() => {
                          if (picked) setSamples((previous) => previous.filter((sample) => sample.checkId !== candidate.checkId));
                          else void select(candidate, check);
                        }} />
                    </Actions>
                  )} />
              );
            })}
          </Rows>
        )}
        {sampleError && <Banner status="error" role="alert" title={sampleError} />}
        <Actions stretchBelow="narrow">
          <Button type="button" label={pinLabel} variant="secondary" isDisabled={!canConfirm}
            aria-describedby={options.length > 0 && !opensChecks ? "window-checks-unavailable" : undefined}
            onClick={() => { if (canConfirm) onPin({ window, samples }); }} />
        </Actions>
      </ContentStack>
    </>
  );
}

export default function GitHubWindowPicker(props: PickerProps) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { access, disabled, onAuthFailure } = props;
  const [windowId, setWindowId] = useState<string>();
  const read = useCallback((before: string | null, signal: AbortSignal) => listCollectionWindows(access, before, signal), [access]);
  const reject = useCallback((failure: unknown) => onAuthFailure(failure instanceof ApiError && failure.status !== 404 ? failure : undefined), [onAuthFailure]);
  const catalogue = useScopeRecords(read, reject);
  const selectedWindow = catalogue.page?.items.find(({ collectionRunId }) => collectionRunId === windowId);
  const cursor = catalogue.page?.nextBefore ?? null;

  return (
    <ContentStack>
      {catalogue.page?.items.length ? (
        <Rows kind="log" aria-label={auditT("collectionWindows")}>
          {catalogue.page.items.map((window) => (
            <ListItem key={window.collectionRunId} label={<Text weight="semibold">{auditT("collectionRunLabel", { id: window.collectionRunId })}</Text>} description={(
              <TightStack>
                <Text type="supporting" color="secondary"><CheckTimestamp value={window.windowFrom} /> {auditT("to")} <CheckTimestamp value={window.windowUntil} /> {auditT("exclusive")}</Text>
                <Text type="supporting" color="secondary">{translate("counts.pullRequest", { count: window.populationCount, value: inlineCount(window.populationCount) })}</Text>
                <Actions stretchBelow="narrow">
                  <Button type="button" label={auditT("reviewCollectionWindowCollectionRunId", { collectionRunId: window.collectionRunId })} variant="secondary" isDisabled={disabled}
                    aria-current={window.collectionRunId === windowId ? "true" : undefined}
                    onClick={() => setWindowId(window.collectionRunId)} />
                </Actions>
              </TightStack>
            )} />
          ))}
        </Rows>
      ) : catalogue.page && <Text as="p" color="secondary">{auditT("noCompletedCollectionWindowsAreAvailable")}</Text>}
      <ScopePageActions label={auditT("collectionWindows2")} status={catalogue.status} hasOlder={cursor !== null}
        disabled={disabled} load={() => void catalogue.load(cursor)} />
      {selectedWindow && <WindowPreview key={selectedWindow.collectionRunId} window={selectedWindow} {...props} />}
    </ContentStack>
  );
}
