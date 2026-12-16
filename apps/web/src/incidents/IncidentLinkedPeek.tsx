import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ControlPeek from "../controls/ControlPeek";
import { ControlScopeError, listControlRevisions } from "../controls/transport";
import { controlRegisterKeys, type PeekedControlState } from "../controls/useControlRegister";
import { classificationLabels, loadDocument } from "../evidence-documents/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates, ScopeLifecycle } from "../program-scope/ScopeStatus";
import { isProgramRecordId, readScopeEntry, scopeKinds, type ScopeDetail } from "../program-scope/transport";
import RiskPeek, { type RiskPeekStatus } from "../risk-register/RiskPeek";
import { readRisk } from "../risk-register/transport";
import { workspaceHref } from "../routes/paths";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFact, InlineFacts, PageFailure, Rows, TightStack } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";

export type LinkedRecordTarget =
  | { kind: "control"; id: string; title: string }
  | { kind: "risk"; id: string; title: string }
  | { kind: "scope"; id: string; title: string }
  | { kind: "document"; id: string; title: string };

function useAuthErrorForwarding(error: unknown, onAccessChange: (error?: ApiError) => void) {
  useEffect(() => {
    if (error instanceof ApiError && error.status === 401) {
      onAccessChange(error);
    }
  }, [error, onAccessChange]);
}

function LinkedControlPeek({
  access,
  controlId,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  controlId: string;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const validId = isProgramRecordId(controlId);
  const query = useQuery({
    queryKey: controlRegisterKeys.peek(access, controlId),
    enabled: validId,
    queryFn: ({ signal }) => listControlRevisions(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });

  useAuthErrorForwarding(query.error, onAccessChange);

  const unavailable = query.isError && (
    query.error instanceof ControlScopeError
    || isNotFoundError(query.error)
    || isAuthError(query.error)
    || (query.error instanceof ApiError && query.error.status === 400)
  );
  const latest = !unavailable ? query.data?.revisions[0] : undefined;
  const loadedControl = latest && latest.id === controlId ? latest : undefined;

  let peekState: Exclude<PeekedControlState, { kind: "closed" }>;
  if (!validId) {
    peekState = { kind: "unavailable" };
  } else if (query.isPending && !loadedControl) {
    peekState = { kind: "loading" };
  } else if (unavailable) {
    peekState = { kind: "unavailable" };
  } else if (loadedControl) {
    peekState = {
      kind: "ready",
      control: loadedControl,
      refreshFailure: query.isError
        ? {
          loadedAt: query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined,
          onRetry: () => void query.refetch(),
          isRetrying: query.isRefetching,
        }
        : undefined,
    };
  } else if (query.isError) {
    peekState = { kind: "error", onRetry: () => void query.refetch() };
  } else {
    peekState = { kind: "unavailable" };
  }

  return (
    <ControlPeek
      access={access}
      peek={peekState}
      focusKey={`control:${controlId}`}
      onClose={onClose}
    />
  );
}

function LinkedRiskPeek({
  access,
  riskId,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  riskId: string;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const validId = isProgramRecordId(riskId);
  const query = useQuery({
    queryKey: ["incidents", ...sessionScopeKey(access), "linked-risk", riskId] as const,
    enabled: validId,
    queryFn: ({ signal }) => readRisk(access, riskId, withRequestTimeout(signal)),
    retry: false,
  });

  useAuthErrorForwarding(query.error, onAccessChange);

  const missing = !validId || (query.isError && (
    query.error instanceof ControlScopeError
    || isNotFoundError(query.error)
    || isAuthError(query.error)
    || (query.error instanceof ApiError && query.error.status === 400)
  ));

  const status: RiskPeekStatus = missing
    ? "missing"
    : query.data
      ? "ready"
      : query.isError
        ? "error"
        : "loading";

  return (
    <RiskPeek
      risk={missing ? undefined : query.data}
      status={status}
      isOpen
      disabled={false}
      canManage={false}
      canReadHistory={false}
      focusKey={`risk:${riskId}`}
      onClose={onClose}
      onRetry={() => void query.refetch()}
      onReassess={() => undefined}
    />
  );
}

function ScopeInScopeSummary({ detail }: { detail: ScopeDetail }) {
  const [held] = heldPeriods(detail.periods);
  if (held) return <ScopeDates from={held.inScopeFrom} retiredOn={held.retiredOn} />;
  const never = neverInScopeRetiredOn(detail.entry.inScopeFrom, detail.entry.retiredOn);
  return never
    ? <NeverInScope retiredOn={never} />
    : <ScopeDates from={detail.entry.inScopeFrom} retiredOn={detail.entry.retiredOn} />;
}

function LinkedScopePeek({
  access,
  entryId,
  fallbackTitle,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  entryId: string;
  fallbackTitle: string;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const validId = isProgramRecordId(entryId);
  const query = useQuery({
    queryKey: ["incidents", ...sessionScopeKey(access), "linked-scope", entryId] as const,
    enabled: validId,
    queryFn: ({ signal }) => readScopeEntry(access, entryId, withRequestTimeout(signal)),
    retry: false,
  });

  useAuthErrorForwarding(query.error, onAccessChange);

  const missing = !validId || (query.isError && (
    query.error instanceof ControlScopeError
    || isNotFoundError(query.error)
    || isAuthError(query.error)
    || (query.error instanceof ApiError && query.error.status === 400)
  ));
  const detail = missing ? undefined : query.data;
  const href = workspaceHref("program-scope", { entry: entryId });

  return (
    <PeekPanel
      title={detail?.entry.name ?? fallbackTitle}
      subtitle={detail ? scopeKinds[detail.entry.kind] : undefined}
      status={detail ? <ScopeLifecycle entry={detail.entry} /> : undefined}
      isOpen
      wholeTimes
      focusKey={`scope:${entryId}`}
      onClose={onClose}
      footer={<Button label="Open in Program scope" variant="secondary" href={href} />}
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
          title="Could not load this scope entry."
          onRetry={() => void query.refetch()}
        />
      ) : !detail ? (
        <PeekSkeleton label="Loading scope entry" />
      ) : (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label="In scope">
                <ScopeInScopeSummary detail={detail} />
              </MetadataListItem>
              <MetadataListItem label="Linked">
                <Text>
                  {detail.entry.linkedControls} {detail.entry.linkedControls === 1 ? "control" : "controls"} ·{" "}
                  {detail.entry.linkedRisks} {detail.entry.linkedRisks === 1 ? "risk" : "risks"}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Updated">
                <DateText value={detail.entry.revisedAt} withTime />
              </MetadataListItem>
            </Facts>
          </ContentStack>
          {detail.entry.description && (
            <PeekBlock title="Description">
              <WrittenText as="p">{detail.entry.description}</WrittenText>
            </PeekBlock>
          )}
          {detail.periods.length > 0 && (
            <PeekBlock title="In-scope periods">
              <Rows aria-label="In-scope periods">
                {detail.periods.map((period) => (
                  <ListItem
                    key={period.id}
                    label={<ScopeDates from={period.inScopeFrom} retiredOn={period.retiredOn} />}
                    description={period.entryReason ? <Text color="secondary">{period.entryReason}</Text> : undefined}
                  />
                ))}
              </Rows>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}

function LinkedDocumentPeek({
  access,
  documentId,
  fallbackTitle,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  documentId: string;
  fallbackTitle: string;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const query = useQuery({
    queryKey: ["incidents", ...sessionScopeKey(access), "linked-document", documentId] as const,
    queryFn: ({ signal }) => loadDocument(documentId, null, withRequestTimeout(signal)),
    retry: false,
  });

  useAuthErrorForwarding(query.error, onAccessChange);

  const missing = query.isError && (
    isNotFoundError(query.error)
    || isAuthError(query.error)
    || (query.error instanceof ApiError && query.error.status === 400)
  );
  const detail = missing ? undefined : query.data;
  const href = workspaceHref("evidence", { section: "documents", document: documentId });

  return (
    <PeekPanel
      title={detail?.document.title ?? fallbackTitle}
      subtitle={detail ? "Evidence document" : undefined}
      isOpen
      wholeTimes
      focusKey={`document:${documentId}`}
      onClose={onClose}
      footer={<Button label="Open in Evidence" variant="secondary" href={href} />}
    >
      {missing ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Evidence document not found"
          description="It may not exist in this workspace, or you may not have access to it."
        />
      ) : !detail && query.isError ? (
        <PageFailure
          kind="load"
          title="Could not load this document."
          onRetry={() => void query.refetch()}
        />
      ) : !detail ? (
        <PeekSkeleton label="Loading evidence document" />
      ) : (
        <>
          <ContentStack>
            <Facts placement="peek">
              <MetadataListItem label="Owner">
                <MemberPerson person={detail.document.owner} />
              </MetadataListItem>
              <MetadataListItem label="Classification">
                <Text>{classificationLabels[detail.document.classification]}</Text>
              </MetadataListItem>
              <MetadataListItem label="Versions">
                <Text hasTabularNumbers>
                  {detail.document.versionCount === 1 ? "1 version" : `${detail.document.versionCount} versions`}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Last uploaded">
                <DateText value={detail.document.currentVersion.uploadedAt} withTime />
              </MetadataListItem>
            </Facts>
          </ContentStack>
          {detail.versions.length > 0 && (
            <PeekBlock title="Versions">
              <Rows aria-label="Document versions">
                {detail.versions.map((version) => (
                  <ListItem
                    key={version.version}
                    label={<Text weight="semibold">Version {version.version}</Text>}
                    description={(
                      <TightStack>
                        <Text color="secondary">{version.fileName}</Text>
                        <InlineFacts>
                          <InlineFact><Person person={version.uploadedBy} inline /></InlineFact>
                          <InlineFact><DateText value={version.uploadedAt} withTime /></InlineFact>
                        </InlineFacts>
                      </TightStack>
                    )}
                  />
                ))}
              </Rows>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}

/**
 * Side peek over an incident record for linked controls, risks, scope entries, and evidence
 * documents (DESIGN.md 1.2: links between records open a peek instead of navigating away).
 */
export function IncidentLinkedPeek({
  access,
  target,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  target: LinkedRecordTarget | null;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  return (
    <OverlayPresence value={target}>
      {(active) => {
        switch (active.kind) {
          case "control":
            return (
              <LinkedControlPeek
                access={access}
                controlId={active.id}
                onClose={onClose}
                onAccessChange={onAccessChange}
              />
            );
          case "risk":
            return (
              <LinkedRiskPeek
                access={access}
                riskId={active.id}
                onClose={onClose}
                onAccessChange={onAccessChange}
              />
            );
          case "scope":
            return (
              <LinkedScopePeek
                access={access}
                entryId={active.id}
                fallbackTitle={active.title}
                onClose={onClose}
                onAccessChange={onAccessChange}
              />
            );
          case "document":
            return (
              <LinkedDocumentPeek
                access={access}
                documentId={active.id}
                fallbackTitle={active.title}
                onClose={onClose}
                onAccessChange={onAccessChange}
              />
            );
        }
      }}
    </OverlayPresence>
  );
}
