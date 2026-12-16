import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useLayoutEffect, useMemo, useRef } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { RetryButton } from "../privacy/PrivacyFeedback";
import { ApiError, type WorkspaceAccess } from "../api";
import ControlPeekById from "../controls/ControlPeekById";
import { ControlScopeError } from "../controls/transport";
import { scopeHref } from "../program-scope/route";
import {
  heldPeriods,
  lastInScopeDay,
  neverInScopeRetiredOn,
} from "../program-scope/ScopeStatus";
import {
  isProgramRecordId,
  readScopeEntry,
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
import { LifecycleText } from "../ui/status/LifecycleText";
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
  const { t } = useTranslation("privacy");
  const [held] = heldPeriods(detail.periods);
  const { inScopeFrom, retiredOn } = held ?? detail.entry;
  const never = neverInScopeRetiredOn(inScopeFrom, retiredOn);
  if (never) {
    return <Trans t={t} i18nKey="processing.scope.never" components={{ date: <DateText value={never} /> }} />;
  }
  const from = <DateText value={inScopeFrom} />;
  return retiredOn
    ? <Trans t={t} i18nKey="processing.scope.period" components={{ from, until: <DateText value={lastInScopeDay(retiredOn)} /> }} />
    : <Trans t={t} i18nKey="processing.scope.openEnded" components={{ from }} />;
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
  const { t } = useTranslation("privacy");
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
      title={missing ? t("processing.scopeEntry") : (entry?.name ?? fallbackTitle)}
      subtitle={entry ? t(`processing.scope.${entry.kind}`) : undefined}
      status={entry ? (
        <LifecycleText
          kind="processing_scope"
          state={entry.status}
          date={entry.status === "pending" ? entry.inScopeFrom : entry.status === "retiring" ? entry.retiredOn ?? undefined : undefined}
        />
      ) : undefined}
      isOpen
      wholeTimes
      focusKey={`scope:${entryId}`}
      onClose={onClose}
      footer={entry ? (
        <OriginScope origin={originLabel}>
          <Button
            label={t("processing.openScope")}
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
          title={t("processing.scopeNotFound")}
          description={t("processing.scopeNotFoundHint")}
        />
      ) : !detail && query.isError ? (
        <PageFailure
          kind="load"
          headingLevel={3}
          accessibilityLevel={2}
          title={t("processing.scopeFailed")}
          action={<RetryButton onClick={() => void query.refetch()} />}
        />
      ) : !detail || !entry ? (
        <PeekSkeleton label={t("processing.scopeLoading")} />
      ) : (
        <ContentStack>
          <Facts placement="peek">
            <MetadataListItem label={t("processing.inScope")}>
              <ScopeInScopeFact detail={detail} />
            </MetadataListItem>
            <MetadataListItem label={t("processing.linked")}>
              <Text>
                {t("processing.controlCount", { count: entry.linkedControls, number: formatInlineCount(entry.linkedControls) })} ·{" "}
                {t("processing.riskCount", { count: entry.linkedRisks, number: formatInlineCount(entry.linkedRisks) })}
              </Text>
            </MetadataListItem>
            <MetadataListItem label={t("processing.currentRevision")}>
              <InlineRow>
                <Text>{t("processing.revisionNumber", { number: formatInlineCount(entry.revision) })}</Text>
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
          <PeekBlock title={t("processing.description")}>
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
