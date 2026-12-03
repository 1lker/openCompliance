import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import MemberName from "../identifiers/MemberName";
import TruncatedIdentifier from "../identifiers/TruncatedIdentifier";
import ProwlerEvidenceForm from "./ProwlerEvidenceForm";
import {
  PROWLER_CHECK_ID,
  PROWLER_SCANNER_VERSION,
  type FreshnessAtImport,
  type ReportedCoverage,
  type ReportedVerdict,
} from "./prowlerEvidenceTransport";
import type { Control } from "./transport";
import {
  useControlProwlerEvidence,
  type ProwlerRevisionFilter,
} from "./useControlProwlerEvidence";
import "./prowler-evidence.css";

type BadgeSpec = {
  label: string;
  icon: IconName;
  variant: "neutral" | "warning" | "error";
  toneClass: string;
};

const VERDICT_BADGES: Record<ReportedVerdict, BadgeSpec> = {
  pass: {
    label: "Scanner reported: Pass",
    icon: "check",
    variant: "neutral",
    toneClass: "prowler-badge-neutral",
  },
  fail: {
    label: "Scanner reported: Fail",
    icon: "close",
    variant: "error",
    toneClass: "prowler-badge-error",
  },
};

const COVERAGE_BADGES: Record<ReportedCoverage, BadgeSpec> = {
  complete: {
    label: "Coverage: Complete",
    icon: "check",
    variant: "neutral",
    toneClass: "prowler-badge-neutral",
  },
  partial: {
    label: "Coverage: Partial",
    icon: "warning",
    variant: "warning",
    toneClass: "prowler-badge-warning",
  },
  unknown: {
    label: "Coverage: Unknown",
    icon: "info",
    variant: "warning",
    toneClass: "prowler-badge-warning",
  },
};

const FRESHNESS_BADGES: Record<FreshnessAtImport, BadgeSpec> = {
  recent: {
    label: "Freshness at import: Recent",
    icon: "info",
    variant: "neutral",
    toneClass: "prowler-badge-neutral",
  },
  stale: {
    label: "Freshness at import: Stale",
    icon: "warning",
    variant: "warning",
    toneClass: "prowler-badge-warning",
  },
};

function ProwlerStatusBadge({ spec }: { spec: BadgeSpec }) {
  return (
    <Badge
      className={`prowler-badge ${spec.toneClass}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="prowler-badge-label">{spec.label}</span>}
    />
  );
}

function serializeFilter(filter: ProwlerRevisionFilter): string {
  if (filter === "all") return "all";
  if (filter === "current") return "current";
  return `rev:${filter}`;
}

function parseFilter(value: string): ProwlerRevisionFilter {
  if (value === "all") return "all";
  if (value === "current") return "current";
  const match = /^rev:([1-9][0-9]*)$/.exec(value);
  return match ? Number(match[1]) : "all";
}

export default function ControlProwlerEvidence({
  access,
  control,
  currentRevision,
  canAttach = true,
  needsReload,
  onAccessError,
  onStaleControl,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  currentRevision?: number;
  canAttach?: boolean;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const vm = useControlProwlerEvidence({
    access,
    control,
    currentRevision,
    canAttach,
    needsReload,
    onAccessError,
    onStaleControl,
    onReloadControl,
  });

  const sectionHeading = useRef<HTMLHeadingElement>(null);
  const attachButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);

  const formOpen = vm.uploadState.kind === "open";
  const isConflict = vm.attachAvailability?.kind === "revision_conflict";

  useLayoutEffect(() => {
    if (hadForm.current && !formOpen) {
      ((isConflict ? reloadButton.current : attachButton.current) ?? sectionHeading.current)?.focus();
    }
    hadForm.current = formOpen;
  }, [formOpen, isConflict]);

  const listBusy =
    vm.listState.kind === "loading"
    || (vm.listState.kind === "ready" && vm.listState.pagingStatus === "loading");
  const nextBefore = vm.listState.kind === "ready" ? vm.listState.page.nextBefore : null;
  const hasHistoricalRevisions = vm.availableRevisions.some(
    (rev) => rev !== vm.effectiveCurrentRevision,
  );
  const showRevisionFilter =
    vm.listState.kind === "ready"
    && vm.listState.page.evidence.length > 0
    && hasHistoricalRevisions
    && control.revision === vm.effectiveCurrentRevision;

  const filterOptions = showRevisionFilter
    ? [
        { value: "all", label: "All retained revisions" },
        {
          value: "current",
          label: `Current revision ${vm.effectiveCurrentRevision}`,
        },
        ...vm.availableRevisions
          .filter((rev) => rev !== vm.effectiveCurrentRevision)
          .map((rev) => ({
            value: `rev:${rev}`,
            label:
              rev < vm.effectiveCurrentRevision
                ? `Revision ${rev} (read-only history)`
                : `Revision ${rev}`,
          })),
      ]
    : [];

  return (
    <VStack
      as="section"
      id="control-prowler-evidence"
      aria-labelledby="prowler-evidence-heading"
      aria-busy={vm.listState.kind === "loading" || undefined}
      gap={3}
      className="prowler-evidence-section"
    >
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="prowler-evidence-heading" level={3} ref={sectionHeading} tabIndex={-1}>
          Prowler scanner results
        </Heading>
        {vm.attachAvailability?.kind === "allowed" && !formOpen && (
          <Button
            ref={attachButton}
            label="Attach Prowler report"
            isDisabled={listBusy}
            onClick={vm.openUploadForm}
          />
        )}
      </HStack>

      <Text as="p" color="secondary">
        Retained Prowler {PROWLER_SCANNER_VERSION} scanner outputs for AWS{" "}
        <Code className="prowler-code">{PROWLER_CHECK_ID}</Code>. Scanner verdicts, reported
        collection coverage, and freshness at import remain separate from control readiness and
        reviewer disposition.
      </Text>

      {vm.listState.kind === "loading" && (
        <Spinner label="Loading Prowler scanner results" />
      )}

      {vm.listState.kind === "scope_unavailable" && (
        <Banner
          status="warning"
          role="alert"
          title="Prowler scanner results unavailable in this scope."
          description={
            vm.listState.reason === "unauthorized"
              ? "Operator workspace access is required to read or attach Prowler scanner results."
              : vm.listState.reason === "demo_workspace"
                ? "Prowler scanner import is disabled in the demo workspace."
                : "This control or Prowler scanner scope is unavailable in the current workspace."
          }
        />
      )}

      {vm.listState.kind === "error" && (
        <Banner
          status="error"
          role="alert"
          title={vm.listState.message}
          endContent={
            <Button
              label="Retry loading Prowler results"
              variant="secondary"
              onClick={() => void vm.load(null)}
            />
          }
        />
      )}

      {vm.attachAvailability?.kind === "revision_conflict" && (
        <Banner
          status="warning"
          role="alert"
          title="The control revision changed."
          description={
            vm.reloadError
            || (vm.attachAvailability.latestObservedRevision
              ? `Retained scanner results already reference control revision ${vm.attachAvailability.latestObservedRevision}. Reload the current control revision before attaching a new report.`
              : "Reload the current control revision, then select the Prowler report file again. Pending uploads are never retargeted to a different revision automatically.")
          }
          endContent={
            <Button
              ref={reloadButton}
              label="Reload control revision"
              variant="secondary"
              isLoading={vm.reloading}
              isDisabled={listBusy}
              onClick={() => void vm.reloadControl()}
            />
          }
        />
      )}

      {vm.attachAvailability?.kind === "disabled_scope" && (
        <Banner
          status="warning"
          role="status"
          title="Prowler report import is not configured for this workspace."
          description="Set OPEN_COMPLIANCE_PROWLER_WORKSPACE and OPEN_COMPLIANCE_PROWLER_AWS_ACCOUNT for a 12-digit commercial AWS account to enable imports. Previously retained results remain readable below."
        />
      )}

      {vm.attachAvailability?.kind === "read_only_history" && (
        <Banner
          status="info"
          role="status"
          title="Read-only scanner history"
          description={
            vm.attachAvailability.reason === "older_revision"
              ? `Viewing retained scanner results for earlier control revision ${vm.attachAvailability.viewingRevision}. New Prowler reports can only be attached to current revision ${vm.attachAvailability.currentRevision}.`
              : "You have read-only access to retained scanner history and cannot attach new Prowler reports."
          }
          endContent={
            vm.attachAvailability.canReturnToCurrent ? (
              <Button
                label="Return to current revision"
                variant="secondary"
                onClick={() => vm.changeRevisionFilter("current")}
              />
            ) : undefined
          }
        />
      )}

      {vm.attachAvailability?.kind === "allowed" && (
        <Text as="p" type="supporting">
          Configured import scope: AWS account{" "}
          <Code className="prowler-code">{vm.attachAvailability.configuredAccountId}</Code> ·
          Attaching to current control revision {control.revision}
        </Text>
      )}

      {vm.uploadState.kind === "open" && vm.attachAvailability?.kind === "allowed" && (
        <ProwlerEvidenceForm
          revision={control.revision}
          configuredAccountId={vm.attachAvailability.configuredAccountId}
          file={vm.uploadState.file}
          prepared={vm.uploadState.prepared}
          readingFile={vm.uploadState.readingFile}
          fileError={vm.uploadState.fileError}
          coverage={vm.uploadState.coverage}
          submitting={vm.uploadState.submitting}
          submitError={vm.uploadState.submitError}
          onSelectFile={vm.selectFile}
          onSelectCoverage={vm.selectCoverage}
          onSubmit={() => void vm.submitUpload()}
          onCancel={vm.closeUploadForm}
        />
      )}

      {vm.announcement && (
        <Text as="p" role="status">
          {vm.announcement}
        </Text>
      )}

      {showRevisionFilter && (
        <VStack maxWidth="24rem">
          <Selector
            label="Filter retained revisions"
            options={filterOptions}
            value={serializeFilter(vm.revisionFilter)}
            onChange={(value) => vm.changeRevisionFilter(parseFilter(value))}
            isDisabled={listBusy || (vm.uploadState.kind === "open" && vm.uploadState.submitting)}
            width="100%"
          />
        </VStack>
      )}

      {vm.listState.kind === "ready" && (
        <>
          {vm.visibleEvidence.length > 0 ? (
            <List hasDividers aria-label="Retained Prowler scanner results">
              {vm.visibleEvidence.map((item) => {
                const revisionTag =
                  item.controlRevision === vm.effectiveCurrentRevision
                    ? "current revision"
                    : item.controlRevision < vm.effectiveCurrentRevision
                      ? "earlier revision"
                      : "newer revision";
                return (
                  <ListItem
                    key={item.id}
                    label={
                      <Text weight="semibold" className="prowler-item-title">
                        Prowler {item.scannerVersion} · {item.checkId}
                      </Text>
                    }
                    description={
                      <VStack gap={2}>
                        <HStack gap={2} wrap="wrap">
                          <ProwlerStatusBadge spec={VERDICT_BADGES[item.reportedVerdict]} />
                          <ProwlerStatusBadge spec={COVERAGE_BADGES[item.reportedCoverage]} />
                          <ProwlerStatusBadge spec={FRESHNESS_BADGES[item.freshnessAtImport]} />
                        </HStack>
                        <VStack gap={1}>
                          <Text type="supporting">
                            Control revision {item.controlRevision} ({revisionTag})
                          </Text>
                          <Text type="supporting">
                            Observed <CheckTimestamp value={item.observedAt} compact />
                          </Text>
                          <Text type="supporting">
                            AWS account <Code className="prowler-code">{item.accountId}</Code> ·
                            Resource <TruncatedIdentifier value={item.resourceId} copyLabel="Copy resource ID" />
                          </Text>
                          <Text type="supporting">
                            Source checksum{" "}
                            <TruncatedIdentifier value={item.sourceDigest} copyLabel="Copy source checksum" />
                          </Text>
                          <Text type="supporting">
                            Submitted by <MemberName memberId={item.submittedByMemberId} /> on{" "}
                            <CheckTimestamp value={item.recordedAt} compact />
                          </Text>
                        </VStack>
                      </VStack>
                    }
                  />
                );
              })}
            </List>
          ) : (
            <Text as="p" color="secondary">
              {vm.revisionFilter === "all"
                ? "No Prowler scanner results have been attached to this control yet."
                : vm.revisionFilter === "current"
                  ? `No Prowler scanner results have been attached to current revision ${vm.effectiveCurrentRevision} yet.`
                  : `No Prowler scanner results recorded for control revision ${vm.revisionFilter}.`}
            </Text>
          )}

          {vm.listState.pagingStatus === "error" && (
            <Banner
              status="error"
              role="alert"
              title="Could not load older Prowler scanner results."
              endContent={
                <Button
                  label="Retry loading older Prowler results"
                  variant="secondary"
                  isDisabled={formOpen}
                  onClick={() => void vm.load(nextBefore)}
                />
              }
            />
          )}

          {nextBefore && vm.listState.pagingStatus !== "error" && (
            <VStack hAlign="start">
              <Button
                label="Load older Prowler results"
                variant="secondary"
                isLoading={vm.listState.pagingStatus === "loading"}
                isDisabled={formOpen || vm.reloading}
                onClick={() => void vm.load(nextBefore)}
              />
            </VStack>
          )}
        </>
      )}
    </VStack>
  );
}
