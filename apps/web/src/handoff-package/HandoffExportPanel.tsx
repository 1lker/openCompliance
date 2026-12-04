import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useToast } from "@astryxdesign/core/Toast";
import type { ApiError, WorkspaceAccess } from "../api";
import { formatBytes } from "../evidence-documents/transport";
import { DateText } from "../ui/DateText";
import { Fingerprint } from "../ui/Fingerprint";
import { Identifier } from "../ui/Identifier";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { EngagementStateAtExport, HandoffExport } from "./transport";
import { useHandoffExports } from "./useHandoffExports";

const TITLE = "Export handoff package";

function ExportRow({ item }: { item: HandoffExport }) {
  return (
    <ListItem
      label={(
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Person person={item.exportedBy} />
          <Text type="body" color="secondary"><DateText value={item.exportedAt} withTime /></Text>
        </HStack>
      )}
      description={(
        <VStack gap={1}>
          <LifecycleText kind="engagement_at_export" state={item.engagementState as EngagementStateAtExport} />
          <HStack gap={1} wrap="wrap" vAlign="center">
            <Text type="supporting">Manifest digest</Text>
            <Identifier value={item.packageDigest} label="manifest digest" />
            <Text type="supporting">· {formatBytes(item.packageSize)}</Text>
          </HStack>
        </VStack>
      )}
    />
  );
}

function HistorySkeleton() {
  return (
    <VStack gap={3} aria-busy="true">
      <VisuallyHidden role="status">Loading past exports</VisuallyHidden>
      {[0, 1].map((index) => (
        <VStack key={index} gap={1} aria-hidden="true">
          <Skeleton width="70%" height="var(--spacing-4)" radius={1} />
          <Skeleton width="45%" height="var(--spacing-3)" radius={1} />
        </VStack>
      ))}
    </VStack>
  );
}

/**
 * The engagement's handoff package: what it holds, the key that signs it, the export action and
 * every package exported so far.
 */
export function HandoffExportPanel({ access, engagementId, isOpen, onClose, onMissing, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  isOpen: boolean;
  onClose: () => void;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const showToast = useToast();
  const { history, status, busy, error, loadingMore, retry, loadMore, exportPackage } = useHandoffExports({
    access,
    engagementId,
    isOpen,
    onExported: () => showToast({ body: "Package exported" }),
    onMissing,
    onAuthFailure,
  });
  const notSetUp = history?.signingConfigured === false;
  const close = (open: boolean) => { if (!open && !busy) onClose(); };

  return (
    <Drawer isOpen={isOpen} onOpenChange={close} label={TITLE} purpose="info" experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={(
          <DrawerHeader
            title={TITLE}
            subtitle="A signed copy of everything the audit team was shown, which the auditor can verify offline."
            onOpenChange={close}
          />
        )}
        content={(
          <LayoutContent>
            <VStack gap={4}>
              {error && <Banner status="error" title={error} collapsible={false} />}
              {notSetUp && (
                <Banner
                  status="warning"
                  title="Signing is not set up"
                  description="No package can be exported until the administrator of the server that runs Open Compliance sets OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE and restarts it."
                />
              )}
              <VStack gap={2}>
                <Heading level={3} accessibilityLevel={2}>What the package holds</Heading>
                <Text>
                  The engagement and its audit team, the selected evidence exactly as pinned, the bytes of each pinned
                  document version, every disposition and follow-up, and the Statement of Applicability when one is selected.
                </Text>
                <Text type="supporting">
                  It records what the audit team was shown. It contains no certification decision and no audit opinion.
                  Policy rosters, populations and sampling, the request list and redaction are not in it yet; its manifest says so.
                </Text>
              </VStack>
              <Divider />
              <VStack gap={2}>
                <Heading level={3} accessibilityLevel={2}>Signing key</Heading>
                {status === "loading" && !history && <Skeleton width="60%" height="var(--spacing-4)" radius={1} />}
                {history?.signingFingerprint && (
                  <>
                    <VStack gap={1}>
                      <Text type="supporting">Fingerprint</Text>
                      <Fingerprint value={history.signingFingerprint} label="signing key fingerprint" />
                    </VStack>
                    <Text type="supporting">
                      Give this fingerprint to the auditor by a channel other than the package, so they can check
                      where it came from when they verify it offline.
                    </Text>
                  </>
                )}
                {history && !history.signingFingerprint && !notSetUp && (
                  <Text type="supporting">The first export creates this workspace's signing key.</Text>
                )}
              </VStack>
              <Divider />
              <VStack gap={2}>
                <Heading level={3} accessibilityLevel={2}>Past exports</Heading>
                {status === "loading" && !history && <HistorySkeleton />}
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
                  <List aria-label="Past exports" hasDividers>
                    {history.exports.map((item) => <ExportRow key={item.id} item={item} />)}
                  </List>
                )}
                {history?.nextAfter && (
                  <HStack>
                    <Button label="Show older exports" variant="ghost" isLoading={loadingMore} onClick={() => void loadMore()} />
                  </HStack>
                )}
              </VStack>
            </VStack>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center" justify="end">
              {notSetUp && <Text type="supporting">Signing must be set up first.</Text>}
              <Button
                label="Export package"
                variant="primary"
                isLoading={busy}
                isDisabled={busy || notSetUp || !history}
                onClick={() => void exportPackage()}
              />
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
