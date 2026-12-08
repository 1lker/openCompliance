import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, restrictedExportClassLabel } from "../audit-engagements/helpers";
import {
  EngagementApiError,
  type MissingRedaction,
  type RestrictedExportClass,
} from "../audit-engagements/types";
import { formatBytes } from "../evidence-documents/transport";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Fingerprint } from "../ui/Fingerprint";
import { Identifier } from "../ui/Identifier";
import { Actions, InlineRow, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  exportHandoffPackage,
  PACKAGE_DOWNLOAD_TIMEOUT_MS,
  PACKAGE_FILE_NAME,
  type EngagementStateAtExport,
  type HandoffExport,
} from "./transport";
import { useHandoffExports } from "./useHandoffExports";

const TITLE = "Export handoff package";

const refusals: Record<string, string> = {
  handoff_signing_not_configured: "Signing is not set up on this server, so no package can be exported.",
  handoff_signing_key_unreadable: "The signing key cannot be opened with this server's secret. An operator can rotate the key in Setup check.",
  audit_handoff_too_large: "This handoff exceeds the maximum export size.",
  redacted_derivative_required: "Redacted derivatives are required before exporting this restricted handoff.",
};
const GENERIC_EXPORT_ERROR = "Could not export the package. Try again.";

function formatMissingRedaction(item: MissingRedaction): string {
  if (item.targetKind === "document_version") return `Document ${item.recordId}`;
  if (item.targetKind === "check_receipt") return `Check ${item.recordId}`;
  return `${item.targetKind} ${item.recordId}`;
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
  isOpen,
  onClose,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  restrictedExportClasses?: readonly RestrictedExportClass[];
  isOpen: boolean;
  onClose: () => void;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const { history, status, loadingMore, retry, loadMore } = useHandoffExports({
    access,
    engagementId,
    isOpen,
    onExported: () => toast.done("Package exported"),
    onMissing,
    onAuthFailure,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [missingRedactions, setMissingRedactions] = useState<readonly MissingRedaction[]>([]);
  const exportController = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) {
      exportController.current?.abort();
      exportController.current = null;
      return;
    }
    setError("");
    setMissingRedactions([]);
    return () => {
      exportController.current?.abort();
      exportController.current = null;
    };
  }, [isOpen, engagementId]);

  async function handleExport() {
    if (busy) return;
    exportController.current?.abort();
    const controller = new AbortController();
    exportController.current = controller;
    setBusy(true);
    setError("");
    setMissingRedactions([]);
    try {
      const blob = await exportHandoffPackage(
        engagementId,
        access,
        AbortSignal.any([controller.signal, AbortSignal.timeout(PACKAGE_DOWNLOAD_TIMEOUT_MS)]),
      );
      if (controller.signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = PACKAGE_FILE_NAME;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
      toast.done("Package exported");
      void retry();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onMissing();
        return;
      }
      const code = failure instanceof EngagementApiError ? failure.code : undefined;
      setError((code && refusals[code]) || GENERIC_EXPORT_ERROR);
      if (failure instanceof EngagementApiError && code === "redacted_derivative_required") {
        setMissingRedactions(failure.missingRedactions);
      }
      if (code === "handoff_signing_not_configured") void retry();
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const notSetUp = history?.signingConfigured === false;
  const restricted = restrictedExportClasses ?? [];

  return (
    <InfoDrawer
      title={TITLE}
      subtitle="A signed copy of everything the audit team was shown, which the auditor can verify offline."
      isOpen={isOpen}
      onClose={onClose}
      isBusy={busy}
      footer={(
        <>
          {notSetUp && <Text type="supporting">Signing must be set up first.</Text>}
          <Button
            label="Export package"
            variant="primary"
            isLoading={busy}
            isDisabled={busy || notSetUp || !history}
            onClick={() => void handleExport()}
          />
        </>
      )}
    >
      {error && (
        <Banner
          status="error"
          role="alert"
          title={error}
          description={missingRedactions.length > 0
            ? `Prepare redacted derivatives for these records before exporting: ${missingRedactions.map(formatMissingRedaction).join(", ")}.`
            : undefined}
          collapsible={false}
        />
      )}
      {notSetUp && (
        <Banner
          status="warning"
          title="Signing is not set up"
          description="No package can be exported until the administrator of the server that runs Open Compliance sets OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE and restarts it."
        />
      )}
      {restricted.length > 0 && (
        <PeekBlock title="Restricted export">
          <InlineRow>
            <LifecycleText kind="retention" state="restricted_export" />
            <Text type="supporting" color="secondary">
              {restricted.map(restrictedExportClassLabel).join(", ")}
            </Text>
          </InlineRow>
          <Text color="secondary">
            Only redacted derivatives are included for restricted record types. Exporting is refused until every non-withdrawn selected record in those classes has a redacted copy.
          </Text>
        </PeekBlock>
      )}
      <PeekBlock title="What the package holds">
        <Text>
          The engagement and its audit team, the selected evidence exactly as pinned, the bytes of each pinned
          document version (or its redacted derivative when restricted), every disposition and follow-up, and the
          Statement of Applicability when one is selected.
        </Text>
        <Text color="secondary">
          It records what the audit team was shown. It contains no certification decision and no audit opinion.
          Policy rosters, populations and sampling, and the request list are not in it yet; its manifest says so.
        </Text>
      </PeekBlock>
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
        {history && !history.signingFingerprint && !notSetUp && (
          <Text color="secondary">The first export creates this workspace's signing key.</Text>
        )}
      </PeekBlock>
      <PeekBlock title="Past exports">
        {status === "loading" && !history && <RegionSkeleton label="Loading past exports" rows={2} />}
        {status === "error" && (
          <Banner
            status="error"
            title="Past exports could not be loaded"
            endContent={<Button label="Retry" onClick={() => void retry()} />}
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
            <Button label="Show older exports" variant="ghost" isLoading={loadingMore} onClick={() => void loadMore()} />
          </Actions>
        )}
      </PeekBlock>
    </InfoDrawer>
  );
}
