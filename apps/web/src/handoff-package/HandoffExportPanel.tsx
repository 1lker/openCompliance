import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, WorkspaceAccess } from "../api";
import { restrictedExportClassLabel } from "../audit-engagements/helpers";
import type { MissingRedaction, RestrictedExportClass } from "../audit-engagements/types";
import { formatBytes } from "../evidence-documents/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Fingerprint } from "../ui/Fingerprint";
import { Identifier } from "../ui/Identifier";
import { Actions, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import type { EngagementStateAtExport, HandoffExport } from "./transport";
import { useHandoffExports } from "./useHandoffExports";

const TITLE = "Export handoff package";

function formatMissingRedaction(
  item: MissingRedaction,
  recordTitles?: ReadonlyMap<string, string>,
): string {
  const title = recordTitles?.get(`${item.targetKind}:${item.recordId}`);
  if (title) return title;
  const shortId = truncateMiddle(item.recordId);
  if (item.targetKind === "document_version") return `Document ${shortId}`;
  if (item.targetKind === "check_receipt") return `Check ${shortId}`;
  return `${item.targetKind} ${shortId}`;
}

function ExportRow({ item }: { item: HandoffExport }) {
  return (
    <ListItem
      label={(
        <InlineRow>
          <Person person={item.exportedBy} />
          <Text color="secondary"><DateText value={item.exportedAt} withTime /></Text>
        </InlineRow>
      )}
      description={(
        <TightStack>
          <LifecycleText kind="engagement_at_export" state={item.engagementState as EngagementStateAtExport} />
          <InlineRow>
            <Text type="supporting">Manifest digest</Text>
            <Identifier value={item.packageDigest} label="manifest digest" />
            <Text type="supporting">· {formatBytes(item.packageSize)}</Text>
          </InlineRow>
        </TightStack>
      )}
    />
  );
}

/**
 * The engagement's handoff package: what it holds, the key that signs it, the export action and
 * every package exported so far.
 */
export function HandoffExportPanel({
  access,
  engagementId,
  restrictedExportClasses,
  recordTitles,
  isOpen,
  onClose,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  restrictedExportClasses?: readonly RestrictedExportClass[];
  recordTitles?: ReadonlyMap<string, string>;
  isOpen: boolean;
  onClose: () => void;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const {
    history, loadedAt, status, busy, error, missingRedactions, loadingMore, retrying, retry, loadMore, exportPackage,
  } = useHandoffExports({
    access,
    engagementId,
    isOpen,
    onExported: () => toast.done("Package exported"),
    onMissing,
    onAuthFailure,
  });

  const notSetUp = history?.signingConfigured === false;
  const restricted = restrictedExportClasses ?? [];

  return (
    <InfoDrawer
      title={TITLE}
      subtitle="A signed copy of everything the audit team was shown, which the auditor can verify offline."
      isOpen={isOpen}
      onClose={onClose}
      isBusy={busy}
      footer={notSetUp ? undefined : (
        <Button
          label="Export package"
          variant="primary"
          isLoading={busy}
          isDisabled={busy || !history}
          onClick={() => void exportPackage()}
        />
      )}
    >
      {error && (
        <Banner
          status="error"
          role="alert"
          title={error}
          description={missingRedactions.length > 0
            ? `Prepare redacted derivatives for these records before exporting: ${missingRedactions.map((item) => formatMissingRedaction(item, recordTitles)).join(", ")}.`
            : undefined}
          collapsible={false}
        />
      )}
      {notSetUp && (
        <NotSetUp
          capability="Audit handoff signing"
          consequence="No package can be exported until signing is set up."
          access={access}
          headingLevel={3}
          inSetupCheck={false}
          onSetupCheckAdvice="The administrator of the server that runs Open Compliance gives the server a readable encryption secret file and restarts it."
        />
      )}
      {restricted.length > 0 && (
        <PeekBlock title="Restricted export">
          <Text>{restricted.map(restrictedExportClassLabel).join(", ")}</Text>
          <Text color="secondary">
            Only redacted derivatives are included for restricted record types. Exporting is refused until every non-withdrawn selected record in those classes has a redacted copy.
          </Text>
        </PeekBlock>
      )}
      <PeekBlock title="What the package holds">
        <Text>
          The engagement and audit team, pinned evidence, selected policy versions and acknowledgement rosters,
          document bytes, every disposition and follow-up, and the Statement of Applicability when selected.
        </Text>
        <Text color="secondary">
          It records what the audit team was shown. It contains no certification decision and no audit opinion.
          Populations and sampling and the request list are not in it yet; its manifest says so.
        </Text>
      </PeekBlock>
      {!notSetUp && (
        <PeekBlock title="Signing key">
          {status === "loading" && !history && <RegionSkeleton label="Loading signing key" rows={1} />}
          {history?.signingFingerprint && (
            <>
              <TightStack>
                <Text type="supporting">Fingerprint</Text>
                <Fingerprint value={history.signingFingerprint} label="signing key fingerprint" />
              </TightStack>
              <Text color="secondary">
                Give this fingerprint to the auditor by a channel other than the package, so they can check
                where it came from when they verify it offline.
              </Text>
            </>
          )}
          {history && !history.signingFingerprint && (
            <Text color="secondary">The first export creates this workspace's signing key.</Text>
          )}
        </PeekBlock>
      )}
      {!(notSetUp && history && history.exports.length === 0 && status !== "error") && (
        <PeekBlock title="Past exports">
          {status === "loading" && !history && <RegionSkeleton label="Loading past exports" rows={2} />}
          {status === "error" && history && (
            <PageFailure
              kind="refresh"
              title="Past exports could not be refreshed"
              loadedAt={loadedAt ?? undefined}
              isRetrying={retrying || loadingMore}
              onRetry={() => void retry()}
            />
          )}
          {status === "error" && !history && (
            <PageFailure
              kind="load"
              title="Past exports could not be loaded"
              isRetrying={retrying}
              onRetry={() => void retry()}
            />
          )}
          {history && history.exports.length === 0 && (
            <EmptyState
              isCompact
              title="No package exported yet"
              description="Each export is listed here with who exported it, when, its manifest digest and its file size."
            />
          )}
          {history && history.exports.length > 0 && (
            <Rows aria-label="Past exports">
              {history.exports.map((item) => <ExportRow key={item.id} item={item} />)}
            </Rows>
          )}
          {history?.nextAfter && (
            <Actions>
              <Button
                label="Show older exports"
                variant="ghost"
                isLoading={loadingMore}
                isDisabled={retrying}
                onClick={() => void loadMore()}
              />
            </Actions>
          )}
        </PeekBlock>
      )}
    </InfoDrawer>
  );
}
