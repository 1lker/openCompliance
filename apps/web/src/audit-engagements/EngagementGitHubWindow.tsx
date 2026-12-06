import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import GitHubWindowFacts from "./GitHubWindowFacts";
import GitHubWindowPicker from "./GitHubWindowPicker";
import { attachWindowSample, type SampleCheck, type WindowSample } from "./githubWindowTransport";
import { isAuthError, selectionMatches } from "./helpers";
import type { AuditEngagementDetail } from "./types";
import { useActionToast } from "../ui/feedback";
import { Mark } from "../ui/marks/Mark";

export default function EngagementGitHubWindow({
  access, detail, onSelectSample, onAuthFailure, onRefresh,
}: {
  access: WorkspaceAccess;
  detail: AuditEngagementDetail;
  onSelectSample: (sample: SampleCheck) => void;
  onAuthFailure: (error?: ApiError) => void;
  onRefresh: () => void;
}) {
  const { engagement, selections } = detail;
  const windowStart = engagement.asOfOn ? undefined : engagement.periodFrom;
  const [saved, setSaved] = useState<WindowSample>();
  const toast = useActionToast();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [staleDetail, setStaleDetail] = useState<AuditEngagementDetail>();
  const request = useRef<AbortController | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const pinned = detail.githubWindowSample ?? saved;
  const existingChecks = selections.filter((selection): selection is SampleCheck & { title: string } => selection.kind === "check");
  const existingCount = selections.length + (detail.manualEvidenceSelections?.length ?? 0)
    + (detail.prowlerEvidence?.length ?? 0) + Number(Boolean(detail.applicabilityStatement));
  const canAttach = access.role === "operator" && !engagement.revokedAt && engagement.state !== "completed" && existingCount < 50;
  const needsRefresh = staleDetail === detail;

  useLayoutEffect(() => () => request.current?.abort(), []);
  useLayoutEffect(() => { if (saved) heading.current?.focus(); }, [saved]);

  const rejectScope = useCallback((failure?: ApiError) => {
    request.current?.abort();
    request.current = null;
    setBusy(false);
    setOpen(false);
    setSaved(undefined);
    onAuthFailure(failure);
  }, [onAuthFailure]);

  async function attach(sample: WindowSample) {
    if (request.current || !open || !canAttach || pinned || needsRefresh) return;
    const controller = new AbortController();
    request.current = controller;
    const signal = controller.signal;
    setBusy(true);
    setError("");
    try {
      const result = await attachWindowSample(
        access, engagement.id, sample, selections, windowStart, engagement.periodUntil, bounded(signal),
      );
      if (signal.aborted) return;
      setSaved(result);
      toast.done("Collection window sample attached.");
      setOpen(false);
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure) || failure instanceof ControlScopeError) {
        rejectScope(isAuthError(failure) ? failure : undefined);
      } else if (failure instanceof ControlApiError && (failure.status === 404
        || ["github_window_sample_already_pinned", "engagement_revoked", "audit_selection_limit"].includes(failure.code ?? ""))) {
        setOpen(false);
        setStaleDetail(detail);
        onRefresh();
      } else if (failure instanceof ControlApiError && failure.status === 409) {
        setError("This collection window or its exact sample is unavailable. Choose the window and sample again.");
      } else {
        setError("Could not attach the window sample. Try again.");
      }
    } finally {
      if (request.current === controller) request.current = null;
      if (!signal.aborted) setBusy(false);
    }
  }

  if (pinned) {
    return (
      <VStack as="section" aria-labelledby="pinned-github-window-heading" gap={3}>
        <Mark kind="connector" id="github" size="lg">
          <Heading level={3} id="pinned-github-window-heading" ref={heading} tabIndex={-1}>Pinned GitHub collection window</Heading>
        </Mark>
        <GitHubWindowFacts window={pinned.window} sampled={pinned.samples.length} />
        <VStack hAlign="start" gap={2}>
          {pinned.samples.map((sample) => {
            const selection = existingChecks.find((candidate) => selectionMatches({ kind: "check", ...sample }, candidate));
            return selection && (
              <Button key={selection.checkId} label={`Inspect sample ${selection.title}`}
                variant="secondary" className="engagements-selection-button" onClick={() => onSelectSample(selection)}>
                <Text type="label" weight="semibold">Inspect sample {selection.title}</Text>
              </Button>
            );
          })}
        </VStack>
      </VStack>
    );
  }
  if (!canAttach) return null;

  return (
    <VStack as="section" aria-labelledby="attach-window-heading" gap={3}>
      <Mark kind="connector" id="github" size="lg">
        <Heading level={3} id="attach-window-heading">GitHub collection window</Heading>
      </Mark>
      <VStack hAlign="start">
        <Button type="button" label={open ? "Cancel window attachment" : "Attach collection window"} variant="secondary"
          className="engagements-touch-action" isDisabled={busy || needsRefresh} aria-expanded={open}
          aria-controls={open ? "attach-collection-window-picker" : undefined}
          onClick={() => { setError(""); setOpen((current) => !current); }} />
      </VStack>
      {needsRefresh && <Banner status="warning" role="alert" title="The engagement changed"
        description="Reload the engagement before attaching a collection window."
        endContent={<Button label="Reload engagement" variant="secondary" onClick={onRefresh} />} />}
      {error && <Banner status="error" role="alert" title={error} />}
      {open && (
        <VStack id="attach-collection-window-picker">
          <GitHubWindowPicker access={access} periodFrom={windowStart} periodUntil={engagement.periodUntil}
            existingChecks={existingChecks} disabled={busy} pinLabel="Attach window sample"
            canPin={(samples) => canAttach && samples.every((sample) =>
              existingChecks.some((candidate) => selectionMatches({ kind: "check", ...sample }, candidate)))}
            onPin={(sample) => void attach(sample)} onAuthFailure={rejectScope} />
        </VStack>
      )}
    </VStack>
  );
}
