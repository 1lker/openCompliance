import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { Identifier } from "../ui/Identifier";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { isAuthError } from "./helpers";
import { auditDocumentDownloadHref, withdrawAuditDocumentVersion } from "./transport";
import type { SelectedDocumentVersion } from "./types";

function SelectedVersionFacts({ item }: { item: SelectedDocumentVersion }) {
  return (
    <VStack gap={1}>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact>Version {item.version}</Fact>
        <Fact>{item.fileName}</Fact>
        <Fact>Evidence date <DateText value={item.evidenceOn} /></Fact>
        <Fact>Uploaded <DateText value={item.uploadedAt} withTime /><ThroughApiToken name={item.uploadedThrough} /></Fact>
      </Text>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text type="supporting" color="secondary">SHA-256</Text>
        <Identifier value={item.digest} label="SHA-256 hash" />
      </HStack>
      {item.withdrawnAt && item.withdrawnByMemberId && (
        <HStack gap={2} vAlign="center" wrap="wrap">
          <LifecycleText kind="record" state="withdrawn" />
          <Person
            person={{ id: item.withdrawnByMemberId, displayName: item.withdrawnByName ?? "", active: true }}
            inline
          />
          <Text type="supporting" color="secondary">
            <DateText value={item.withdrawnAt} withTime />
          </Text>
        </HStack>
      )}
    </VStack>
  );
}

/** Document versions frozen into the engagement, readable by its reviewer until access is withdrawn. */
export default function PinnedDocumentVersions({ access, engagementId, revoked, items, headingLevel = 3, onChanged, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  revoked: boolean;
  items: SelectedDocumentVersion[];
  headingLevel?: 2 | 3;
  onChanged: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [confirming, setConfirming] = useState<SelectedDocumentVersion>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const withdrawing = useRef<AbortController | null>(null);

  useEffect(() => () => withdrawing.current?.abort(), []);

  async function withdraw(item: SelectedDocumentVersion) {
    withdrawing.current?.abort();
    const controller = new AbortController();
    withdrawing.current = controller;
    setBusy(true);
    setError("");
    try {
      await withdrawAuditDocumentVersion(
        engagementId,
        item,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        AbortSignal.any([controller.signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]),
      );
      if (controller.signal.aborted) return;
      setConfirming(undefined);
      onChanged();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) onAuthFailure(failure);
      else setError("Access could not be withdrawn. Try again.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <Region title="Documents" headingId="engagement-documents-heading" level={headingLevel}>
      <VStack gap={3}>
        {error && <Banner status="error" role="alert" title={error} />}
        <List hasDividers edge="flush" aria-label="Selected document versions">
          {items.map((item) => (
            <ListItem
              key={`${item.documentId}:${item.version}`}
              align="start"
              label={item.documentTitle}
              description={<SelectedVersionFacts item={item} />}
              endContent={item.withdrawnAt ? undefined : (
                <HStack gap={2} vAlign="center">
                  <Link href={auditDocumentDownloadHref(engagementId, item)} download aria-label={`Download version ${item.version}`}>
                    Download
                  </Link>
                  {access.role === "operator" && !revoked && (
                    <MoreMenu label="More document actions" alignment="end" items={[
                      { label: "Withdraw access", variant: "destructive", onClick: () => setConfirming(item) },
                    ]} />
                  )}
                </HStack>
              )}
            />
          ))}
        </List>
        <AlertDialog
          isOpen={confirming !== undefined}
          onOpenChange={(open) => { if (!open && !busy) setConfirming(undefined); }}
          title="Withdraw access?"
          description={confirming
            ? `The reviewer can no longer download ${confirming.documentTitle}, version ${confirming.version}. The engagement keeps its digest and shows it as withdrawn.`
            : ""}
          actionLabel="Withdraw access"
          actionVariant="destructive"
          isActionLoading={busy}
          onAction={() => { if (confirming) void withdraw(confirming); }}
        />
      </VStack>
    </Region>
  );
}
