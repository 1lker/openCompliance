import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { controlRecordHref } from "../controls/links";
import { INTERVAL_LABELS } from "../controls/evidenceType";
import { evidenceText } from "../evidence/messages";
import { MemberPerson } from "../people/useMemberPeople";
import { isProgramRecordId } from "../program-scope/transport";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { hrefForViewSearch } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { formatCount, formatDate } from "../ui/format";
import { Actions, ContentStack, Facts, InlineFacts, ListRow, Page, PageFailure, Rows } from "../ui/layout";
import { OutcomeAttention, OutcomeBody, OutcomePanel, OutcomeSection } from "../ui/layout/OutcomePanel";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { EvidenceItemStateText } from "../ui/status/EvidenceItemStateText";
import { StatusMark } from "../ui/status/StatusMark";
import { reachesSection } from "../workspace-session/capabilities";
import { canPinDocumentToControl } from "./controlPinning";
import { DocumentDrawers, DocumentParts, isStored } from "./DocumentPeek";
import { countsNow, documentSentence } from "./documentSentence";
import { DocumentUploadDrawer } from "./DocumentUploadDrawer";
import { evidenceDocumentKeys } from "./queries";
import { documentsSearch } from "./route";
import {
  classificationLabels,
  loadDocument,
  loadDocumentUses,
  type DocumentDetail,
  type DocumentUse,
  type DocumentVersion,
} from "./transport";

const USES_SECTION = "document-uses";
const DOCUMENTS_HREF = hrefForViewSearch(documentsSearch);

type Opened =
  | { kind: "preview" | "redaction"; version: DocumentVersion }
  | { kind: "hold"; recordId: string }
  | { kind: "pin" }
  | { kind: "upload" }
  | null;

function UseState({ use }: { use: DocumentUse }) {
  const { t } = useTranslation("evidence-connectors");
  switch (use.state) {
    case "replaced": return <StatusMark form="plain" label={t("evidence.record.replaced")} />;
    case "earlier_revision": return <StatusMark form="plain" label={t("evidence.record.earlierRevision")} />;
    case "retired": return <StatusMark form="plain" label={t("evidence.record.retired")} />;
    default:
      return <EvidenceItemStateText state={use.state} required evidenceOn={use.evidenceOn} dueOn={use.dueOn} />;
  }
}

/** Until when a use counts and why: its own date, or what stands in for one. A use due soon says its date in its state. */
function untilText(use: DocumentUse): string | null {
  if (use.dueOn) {
    if (use.state === "due_soon") return null;
    return evidenceText(use.state === "stale" ? "evidence.record.wasDue" : "evidence.record.countsUntil", { date: formatDate(use.dueOn) });
  }
  switch (use.cadence) {
    case "when_it_happens": return evidenceText("evidence.record.whenItHappens");
    case "kept_current": return evidenceText("evidence.record.keptUpToDate");
    case "periodic": return evidenceText("evidence.record.noSchedule");
    case "continuous": return evidenceText("evidence.record.noEndDate");
    case null: return use.controlInterval
      ? evidenceText("evidence.record.controlSchedule", { interval: INTERVAL_LABELS[use.controlInterval] })
      : null;
  }
}

function UseRows({ uses, label, newestVersion }: { uses: readonly DocumentUse[]; label: string; newestVersion: number }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <Rows aria-label={label}>
      {uses.map((use, index) => (
        <ListRow
          key={`${use.controlId}:${index}`}
          title={<bdi>{use.itemName ?? use.controlTitle}</bdi>}
          href={controlRecordHref(use.controlId)}
          wrapMeta
          meta={<InlineFacts items={[
            use.itemName && <bdi>{use.controlTitle}</bdi>,
            use.state !== "current" && use.state !== "stale" && <>{t("evidence.evidenceDate")} <DateText value={use.evidenceOn} /></>,
            use.version < newestVersion && t("evidence.record.olderVersion", { version: use.version, newest: newestVersion }),
            countsNow(use) && untilText(use),
          ]} />}
          status={<UseState use={use} />}
        />
      ))}
    </Rows>
  );
}

/** Late evidence first, then what falls due next, then the rest. */
const USE_ORDER: Record<DocumentUse["state"], number> = {
  stale: 0, due_soon: 1, current: 2, replaced: 3, earlier_revision: 3, not_applicable: 3, retired: 3,
};

/**
 * One stored document on its own page (DESIGN.md pattern 1, record detail): what it is evidence for and until when,
 * then the controls that use it, the file, its versions and copies. The side panel over the list shows the same file
 * parts (`DocumentParts`), so the two never disagree.
 */
export default function DocumentRecordPage({ access, documentId, onAccessChange }: {
  access: WorkspaceAccess;
  documentId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  useOwnPageHeader(true);
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [opened, setOpened] = useState<Opened>(null);
  const isValidId = isProgramRecordId(documentId);
  const versions = useInfiniteQuery({
    queryKey: evidenceDocumentKeys.versions(access, documentId),
    queryFn: ({ pageParam, signal }) => loadDocument(documentId, pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextBefore,
    enabled: isValidId,
  });
  const uses = useQuery({
    queryKey: evidenceDocumentKeys.uses(access, documentId),
    queryFn: ({ signal }) => loadDocumentUses(documentId, signal),
    enabled: isValidId,
  });
  const pages = versions.data?.pages ?? [];
  const detail: DocumentDetail | undefined = pages[0] && {
    ...pages[0],
    versions: pages.flatMap((page) => page.versions),
    nextBefore: pages.at(-1)?.nextBefore ?? null,
  };
  const failure = versions.error ?? uses.error;
  const isSignedOut = failure instanceof ApiError && failure.status === 401;
  useEffect(() => {
    if (isSignedOut) onAccessChange(failure);
  }, [isSignedOut]);
  const isMissing = !isValidId
    || (versions.error instanceof ApiError && (versions.error.status === 404 || versions.error.status === 400));
  useRecordTitle(isMissing ? t("evidence.documentNotFound") : detail?.document.title);

  const crumbs = (title: string) => (
    <Breadcrumbs label={t("evidence.documents")}>
      <BreadcrumbItem href={DOCUMENTS_HREF}>{t("evidence.documents")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );
  if (isMissing) {
    return (
      <Page type="record" title={t("evidence.document")} breadcrumbs={crumbs(t("evidence.document"))}>
        <RecordNotFound title={t("evidence.documentNotFound")} back={{ href: DOCUMENTS_HREF, label: t("evidence.backToDocuments") }} />
      </Page>
    );
  }
  if (!detail) {
    if (!versions.isError || isSignedOut) {
      return <PageSkeleton kind="record" hasOutcome label={t("evidence.loadingDocument")} breadcrumbs={crumbs(t("evidence.document"))} />;
    }
    const isDenied = versions.error instanceof ApiError && versions.error.status === 403;
    return (
      <Page type="record" title={t("evidence.document")} breadcrumbs={crumbs(t("evidence.document"))}>
        {isDenied
          ? <PageFailure kind="denied" title={t("evidence.documentUnavailable")} description={t("evidence.yourRoleInThisWorkspaceDoesNot")} />
          : <PageFailure kind="load" title={t("evidence.couldNotLoadThisDocument")} onRetry={() => void versions.refetch()} />}
      </Page>
    );
  }

  const { document, limits } = detail;
  const isStorageSetUp = limits !== null;
  const newest = detail.versions.find(isStored) ?? null;
  const ordered = uses.data && [...uses.data].sort((a, b) => USE_ORDER[a.state] - USE_ORDER[b.state]);
  const counting = ordered?.filter(countsNow) ?? [];
  const ended = ordered?.filter((use) => !countsNow(use)) ?? [];
  const late = counting.filter((use) => use.state === "stale").length;
  const older = counting.filter((use) => use.version < document.currentVersion.version).length;
  const target = { sectionId: USES_SECTION };
  const open = [
    ...(late > 0 ? [{ key: "late", target, label: t("evidence.record.lateUses", { count: late, formattedCount: formatCount(late) }) }] : []),
    ...(older > 0 ? [{ key: "older", target, label: t("evidence.record.olderUses", { count: older, formattedCount: formatCount(older) }) }] : []),
  ];
  const canPin = canPinDocumentToControl(access) && newest !== null;
  const canHold = reachesSection(access, "manageLegalHolds") && newest !== null;
  const close = () => setOpened(null);
  const refresh = () => void queryClient.invalidateQueries({ queryKey: evidenceDocumentKeys.all(access) });

  return (
    <Page
      type="record"
      title={document.title}
      breadcrumbs={crumbs(document.title)}
      secondaryActions={canHold || canPin ? (
        <>
          {canHold && (
            <MoreMenu label={t("evidence.moreDocumentActions")} alignment="end" items={[{
              label: t("evidence.placeLegalHold"),
              onClick: () => setOpened({ kind: "hold", recordId: `${document.id}:v${newest.version}` }),
            }]} />
          )}
          {canPin && <Button label={t("evidence.pinToControl")} variant="secondary" onClick={() => setOpened({ kind: "pin" })} />}
        </>
      ) : undefined}
      primaryAction={isStorageSetUp
        ? <Button label={t("evidence.uploadNewVersion")} variant="primary" onClick={() => setOpened({ kind: "upload" })} />
        : undefined}
      notice={versions.isRefetchError || uses.isRefetchError ? (
        <PageFailure kind="refresh" title={t("evidence.documentCouldNotBeRefreshed")}
          onRetry={() => { void versions.refetch(); void uses.refetch(); }} />
      ) : undefined}
      plainFacts
      facts={(
        <Facts placement="page">
          <MetadataListItem label={t("evidence.owner")}><MemberPerson person={document.owner} /></MetadataListItem>
          <MetadataListItem label={t("evidence.lastUploaded")}><DateText value={document.currentVersion.uploadedAt} withTime /></MetadataListItem>
          <MetadataListItem label={t("evidence.classification")}>{classificationLabels[document.classification]}</MetadataListItem>
        </Facts>
      )}
      overlays={(
        <>
          <DocumentDrawers
            access={access}
            limits={limits}
            detail={detail}
            isStorageSetUp={isStorageSetUp}
            previewing={opened?.kind === "preview" ? opened.version : null}
            redacting={opened?.kind === "redaction" ? opened.version : null}
            holding={opened?.kind === "hold" ? opened.recordId : null}
            isPinning={opened?.kind === "pin"}
            isLoadingMoreVersions={versions.isFetchingNextPage}
            onLoadMoreVersions={() => void versions.fetchNextPage()}
            onPreviewClose={close}
            onRedactingClose={close}
            onHoldingClose={close}
            onPinningClose={close}
            onPinned={refresh}
            onAccessChange={onAccessChange}
          />
          <DocumentUploadDrawer
            access={access}
            limits={limits}
            target={opened?.kind === "upload" ? { kind: "version", documentId: document.id, title: document.title } : null}
            onClose={(storedDocumentId) => {
              close();
              if (storedDocumentId) refresh();
            }}
            onUploaded={(_documentId, message) => {
              close();
              if (message) toast.done(message);
              refresh();
            }}
            onStorageUnavailable={() => {
              close();
              refresh();
            }}
            onAccessChange={onAccessChange}
          />
        </>
      )}
    >
      <ContentStack>
        {uses.data ? (
          <OutcomePanel isSlim {...documentSentence(document, uses.data)}>
            <OutcomeAttention items={open} />
          </OutcomePanel>
        ) : uses.isError ? (
          <PageFailure kind="load" title={t("evidence.record.couldNotLoadUses")} isRetrying={uses.isFetching} onRetry={() => void uses.refetch()} />
        ) : <RegionSkeleton label={t("evidence.record.loadingUses")} rows={2} />}
        <OutcomeBody>
          {uses.data && (
            <OutcomeSection id={USES_SECTION} title={t("evidence.record.usedFor")}>
              {counting.length > 0
                ? <UseRows uses={counting} label={t("evidence.record.usedFor")} newestVersion={document.currentVersion.version} />
                : <ContentStack>
                  <Text color="secondary">{t(canPin ? "evidence.record.noUsesHint" : "evidence.record.noUses")}</Text>
                  {canPin && (
                    <Actions>
                      <Button label={t("evidence.pinToControl")} variant="secondary" onClick={() => setOpened({ kind: "pin" })} />
                    </Actions>
                  )}
                </ContentStack>}
            </OutcomeSection>
          )}
          {ended.length > 0 && (
            <OutcomeSection title={t("evidence.record.noLongerCounts")}>
              <UseRows uses={ended} label={t("evidence.record.noLongerCounts")} newestVersion={document.currentVersion.version} />
            </OutcomeSection>
          )}
          <DocumentParts
            isPage
            access={access}
            detail={detail}
            isStorageSetUp={isStorageSetUp}
            isLoadingMoreVersions={versions.isFetchingNextPage}
            onLoadMoreVersions={() => void versions.fetchNextPage()}
            onCreateRedaction={(version) => setOpened({ kind: "redaction", version })}
            onAccessChange={onAccessChange}
            onPreview={(version) => setOpened({ kind: "preview", version })}
          />
        </OutcomeBody>
      </ContentStack>
    </Page>
  );
}
