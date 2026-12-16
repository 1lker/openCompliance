import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useLayoutEffect, useMemo, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ControlPeekById from "../controls/ControlPeekById";
import { ControlScopeError } from "../controls/transport";
import { scopeHref } from "../program-scope/route";
import {
  heldPeriods,
  NeverInScope,
  neverInScopeRetiredOn,
  ScopeDates,
  ScopeLifecycle,
} from "../program-scope/ScopeStatus";
import {
  isProgramRecordId,
  readScopeEntry,
  scopeKinds,
  type ScopeDetail,
} from "../program-scope/transport";
import { riskRegisterKeys } from "../risk-register/queries";
import RiskPeek, { type RiskPeekStatus } from "../risk-register/RiskPeek";
import { readRisk } from "../risk-register/transport";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineRow, PageFailure } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import type { VendorRoute } from "../vendors/route";
import { loadVendor, type VendorDetail } from "../vendors/transport";
import type { Loaded } from "../vendors/useVendors";
import { VendorPeek } from "../vendors/VendorPeek";
import { reachesSection } from "../workspace-session/capabilities";

export type LinkedRecordPeekTarget =
  | { kind: "risk"; id: string; title: string }
  | { kind: "vendor"; id: string; title: string }
  | { kind: "control"; id: string; title: string }
  | { kind: "scope"; id: string; title: string };

function isUnavailableFailure(failure: unknown): boolean {
  return (
    failure instanceof ControlScopeError
    || isNotFoundError(failure)
    || isAuthError(failure)
    || (failure instanceof ApiError && failure.status === 400)
  );
}

/**
 * Forwards an HTTP 200 session/workspace scope mismatch (`ControlScopeError`) to the workspace
 * session boundary so the mounted record page withdraws and revalidates access immediately.
 */
function useForwardControlScopeError(
  error: unknown,
  onAccessChange: (error?: ApiError) => void,
) {
  const reportedError = useRef<unknown>(null);
  useLayoutEffect(() => {
    if (!(error instanceof ControlScopeError)) {
      reportedError.current = null;
      return;
    }
    if (reportedError.current === error) return;
    reportedError.current = error;
    onAccessChange();
  }, [error, onAccessChange]);
}

async function readScopedVendor(
  access: WorkspaceAccess,
  vendorId: string,
  signal: AbortSignal,
): Promise<VendorDetail> {
  if (access.role !== "operator" || !isProgramRecordId(vendorId)) {
    throw new ControlScopeError();
  }
  const detail = await loadVendor(vendorId, signal);
  if (!sameMemberScope(detail.access, access) || detail.vendor.id !== vendorId) {
    throw new ControlScopeError();
  }
  return detail;
}

function LinkedRiskPeek({
  access,
  riskId,
  originLabel,
  onAccessChange,
  onClose,
}: {
  access: WorkspaceAccess;
  riskId: string;
  originLabel: string;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const validId = isProgramRecordId(riskId);
  const query = useQuery({
    queryKey: riskRegisterKeys.detail(access, riskId),
    enabled: validId,
    queryFn: ({ signal }) => readRisk(access, riskId, withRequestTimeout(signal)),
    retry: false,
  });

  useForwardControlScopeError(query.error, onAccessChange);

  let status: RiskPeekStatus;
  if (!validId || (query.isError && isUnavailableFailure(query.error))) {
    status = "missing";
  } else if (query.data) {
    status = "ready";
  } else if (query.isError) {
    status = "error";
  } else {
    status = "loading";
  }

  return (
    <OriginScope origin={originLabel}>
      <RiskPeek
        risk={status === "ready" ? query.data : undefined}
        status={status}
        isOpen
        disabled={false}
        canManage={false}
        canReadHistory={reachesSection(access, "riskHistory")}
        focusKey={`risk:${riskId}`}
        onClose={onClose}
        onRetry={() => void query.refetch()}
        onReassess={() => undefined}
      />
    </OriginScope>
  );
}

function LinkedVendorPeek({
  access,
  vendorId,
  originLabel,
  onAccessChange,
  onClose,
}: {
  access: WorkspaceAccess;
  vendorId: string;
  originLabel: string;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const validId = isProgramRecordId(vendorId);
  const query = useQuery({
    queryKey: ["processing-activities", ...sessionScopeKey(access), "linked-vendor", vendorId],
    enabled: validId,
    queryFn: ({ signal }) => readScopedVendor(access, vendorId, withRequestTimeout(signal)),
    retry: false,
  });

  useForwardControlScopeError(query.error, onAccessChange);

  const route = useMemo<VendorRoute>(
    () => ({
      view: "all",
      search: "",
      status: [],
      tier: [],
      owner: [],
      sort: "newest",
      before: null,
      page: 1,
      peekId: vendorId,
      vendorId: null,
      tab: "reviews",
      questionnaire: false,
      item: null,
    }),
    [vendorId],
  );

  let state: Loaded<VendorDetail>;
  if (!validId || (query.isError && isUnavailableFailure(query.error))) {
    state = { status: "missing", data: null };
  } else if (query.data) {
    state = { status: "ready", data: query.data };
  } else if (query.isError) {
    state = { status: "failed", data: null };
  } else {
    state = { status: "loading", data: null };
  }

  return (
    <OriginScope origin={originLabel}>
      <VendorPeek
        access={access}
        route={route}
        summary={null}
        state={state}
        canManage={false}
        canApprove={false}
        previousId={null}
        nextId={null}
        onClose={onClose}
        onStep={() => undefined}
        onRetry={() => void query.refetch()}
        onOwnerSaved={() => undefined}
        onTask={() => undefined}
        onAccessChange={onAccessChange}
      />
    </OriginScope>
  );
}

function ScopeInScopeFact({ detail }: { detail: ScopeDetail }) {
  const [held] = heldPeriods(detail.periods);
  if (held) return <ScopeDates from={held.inScopeFrom} retiredOn={held.retiredOn} />;
  const never = neverInScopeRetiredOn(detail.entry.inScopeFrom, detail.entry.retiredOn);
  return never
    ? <NeverInScope retiredOn={never} />
    : <ScopeDates from={detail.entry.inScopeFrom} retiredOn={detail.entry.retiredOn} />;
}

function LinkedScopeEntryPeek({
  access,
  entryId,
  fallbackTitle,
  originLabel,
  onAccessChange,
  onClose,
}: {
  access: WorkspaceAccess;
  entryId: string;
  fallbackTitle: string;
  originLabel: string;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const validId = isProgramRecordId(entryId);
  const query = useQuery({
    queryKey: ["processing-activities", ...sessionScopeKey(access), "linked-scope", entryId],
    enabled: validId,
    queryFn: ({ signal }) => readScopeEntry(access, entryId, withRequestTimeout(signal)),
    retry: false,
  });

  useForwardControlScopeError(query.error, onAccessChange);

  const missing = !validId || (query.isError && isUnavailableFailure(query.error));
  const detail = !missing ? query.data : undefined;
  const entry = detail?.entry;

  return (
    <PeekPanel
      title={missing ? "Scope entry" : (entry?.name ?? fallbackTitle)}
      subtitle={entry ? scopeKinds[entry.kind] : undefined}
      status={entry ? <ScopeLifecycle entry={entry} /> : undefined}
      isOpen
      wholeTimes
      focusKey={`scope:${entryId}`}
      onClose={onClose}
      footer={entry ? (
        <OriginScope origin={originLabel}>
          <Button
            label="Open in Program scope"
            variant="secondary"
            href={scopeHref({
              filter: entry.status === "retired" ? "retired" : "active",
              entryId: entry.id,
            })}
          />
        </OriginScope>
      ) : undefined}
    >
      {missing ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Scope entry not found"
          description="It may not exist in this workspace."
        />
      ) : !detail && query.isError ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          accessibilityLevel={2}
          title="Could not load this scope entry."
          onRetry={() => void query.refetch()}
        />
      ) : !detail || !entry ? (
        <PeekSkeleton label="Loading scope entry" />
      ) : (
        <ContentStack>
          <Facts placement="peek">
            <MetadataListItem label="In scope">
              <ScopeInScopeFact detail={detail} />
            </MetadataListItem>
            <MetadataListItem label="Linked">
              <Text>
                {entry.linkedControls} {entry.linkedControls === 1 ? "control" : "controls"} ·{" "}
                {entry.linkedRisks} {entry.linkedRisks === 1 ? "risk" : "risks"}
              </Text>
            </MetadataListItem>
            <MetadataListItem label="Current revision">
              <InlineRow>
                <Text>Revision {entry.revision}</Text>
                {entry.revisedBy && (
                  <>
                    <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
                    <Person person={entry.revisedBy} inline />
                  </>
                )}
                <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
                <Text type="supporting" color="secondary">
                  <DateText value={entry.revisedAt} withTime />
                </Text>
              </InlineRow>
            </MetadataListItem>
          </Facts>
          <PeekBlock title="Description">
            <WrittenText as="p">{entry.description}</WrittenText>
          </PeekBlock>
        </ContentStack>
      )}
    </PeekPanel>
  );
}

/**
 * In-place linked-record peek host for processing activity details and DPIA tabs (DESIGN.md 1.2).
 * Opens linked risks, vendors, controls, and scope systems over the current record page.
 */
export default function ProcessingActivityLinkedPeek({
  access,
  target,
  originLabel,
  onAccessChange,
  onClose,
}: {
  access: WorkspaceAccess;
  target: LinkedRecordPeekTarget;
  originLabel: string;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  switch (target.kind) {
    case "risk":
      return (
        <LinkedRiskPeek
          access={access}
          riskId={target.id}
          originLabel={originLabel}
          onAccessChange={onAccessChange}
          onClose={onClose}
        />
      );
    case "vendor":
      return (
        <LinkedVendorPeek
          access={access}
          vendorId={target.id}
          originLabel={originLabel}
          onAccessChange={onAccessChange}
          onClose={onClose}
        />
      );
    case "control":
      return (
        <ControlPeekById
          access={access}
          controlId={target.id}
          originLabel={originLabel}
          focusKey={`control:${target.id}`}
          onAccessChange={onAccessChange}
          onClose={onClose}
        />
      );
    case "scope":
      return (
        <LinkedScopeEntryPeek
          access={access}
          entryId={target.id}
          fallbackTitle={target.title}
          originLabel={originLabel}
          onAccessChange={onAccessChange}
          onClose={onClose}
        />
      );
  }
}
