import { overflowLabels, formatCount, translate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { StatementOutcome } from "../applicability-statements/StatementOutcome";
import type { StatementStanding } from "../applicability-statements/transport";
import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { ApiError, apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  EmptyState,
  Facts,
  FilterBar,
  FilterFooter,
  FilterSelector,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  PageFailure,
  Region,
  RegisterTable,
  RequirementCode,
  TightStack,
} from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { truncateMiddle } from "../ui/truncate";
import {
  ANNEX_A_DOMAIN_LABELS,
  implementationStatusLabel,
} from "./labels";
import {
  invalidateSoaQueries,
  iso27001IsmsKeys,
  iso27001SoaDetailQuery,
  iso27001SoaListQuery,
  upsertSoaHeaderInCache,
} from "./queries";
import { iso27001Href, type AnnexADomain, type Iso27001NavigateOptions, type Iso27001Route } from "./route";
import SoaApproveDialog from "./SoaApproveDialog";
import SoaEntryDrawer from "./SoaEntryDrawer";
import {
  createIso27001SoaDraft,
  exportIso27001SoaVersion,
  seedIso27001SoaFromAdopted,
  type Iso27001SoaDetail,
  type Iso27001SoaEntry,
  type Iso27001SoaFormat,
  type Iso27001SoaHeader,
  type Iso27001SoaSummary,
} from "./transport";
import { saveBlob } from "../shared/download";
import { downloadFailureText } from "../shared/downloadFailure";

type EntryFilter = "all" | "applicable" | "excluded" | "needs_justification" | "suggested_exclusion";

const DOMAIN_OPTIONS = [
  { value: "", get label() { return translate("allDomains"); } },
  { value: "A.5", get label() { return ANNEX_A_DOMAIN_LABELS["A.5"]; } },
  { value: "A.6", get label() { return ANNEX_A_DOMAIN_LABELS["A.6"]; } },
  { value: "A.7", get label() { return ANNEX_A_DOMAIN_LABELS["A.7"]; } },
  { value: "A.8", get label() { return ANNEX_A_DOMAIN_LABELS["A.8"]; } },
];

const ENTRY_FILTER_OPTIONS = [
  { value: "all", get label() { return translate("allControls"); } },
  { value: "applicable", get label() { return translate("applicableStatus"); } },
  { value: "excluded", get label() { return translate("excludedStatus"); } },
  { value: "needs_justification", get label() { return translate("needsJustification"); } },
  { value: "suggested_exclusion", get label() { return translate("suggestedExclusion"); } },
];

/** Where the Annex A controls of a version stand. The server counts a status only for a control that applies. */
function soaStanding(version: Iso27001SoaHeader): StatementStanding {
  const { applicableCount, excludedCount, implementedCount, inProgressCount, notImplementedCount } = version;
  return {
    excluded: excludedCount,
    implemented: implementedCount,
    inProgress: inProgressCount,
    notImplemented: notImplementedCount,
    notRecorded: applicableCount - implementedCount - inProgressCount - notImplementedCount,
  };
}

function NewDraftDialog({
  access,
  approvedVersions,
  onCreated,
  onClose,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  approvedVersions: readonly Iso27001SoaHeader[];
  onCreated: (detail: Iso27001SoaDetail) => void;
  onClose: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [title, setTitle] = useState(t("isoIEC270012022StatementOfApplicability"));
  const [copyFromId, setCopyFromId] = useState(approvedVersions[0]?.id ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestIdRef = useRef(createRequestId("soa-draft"));
  const controllerRef = useRef<AbortController | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;

  useEffect(() => {
    setBusy(false);
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
  }, [scopeKey]);

  const trimmedTitle = trimProgramText(title);
  const titleTooLong = codePointLength(trimmedTitle) > TITLE_MAX;

  const copyOptions = useMemo(
    () => [
      { value: "", label: t("startBlankAll93AnnexAControls") },
      ...approvedVersions.map((ver) => ({
        value: ver.id,
        label: t("copyFromV", { versionNumber: formatCount(ver.versionNumber), title: ver.title }),
      })),
    ],
    [approvedVersions, t],
  );

  async function handleSubmit() {
    if (busy || titleTooLong) return;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setBusy(true);
    setError("");
    try {
      const created = await createIso27001SoaDraft(
        access,
        {
          title: trimmedTitle || null,
          copyFromVersionId: copyFromId || null,
        },
        requestIdRef.current,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      onCreated(created);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "iso27001_soa_draft_already_exists") {
        setError(t("editExistingDraft"));
        return;
      }
      if (code === "request_id_reused") {
        requestIdRef.current = createRequestId("soa-draft");
      }
      setError(t("couldNotCreateANewStatementOf"));
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      title={t("newStatementOfApplicabilityDraft")}
      subtitle={t("createsAnEditable93ControlISOIEC")}
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("createDraft")}
      isSubmitting={busy}
      error={error || undefined}
    >
      <TextInput
        label={t("draftTitle")}
        value={title}
        onChange={(value) => {
          setTitle(value);
          requestIdRef.current = createRequestId("soa-draft");
          setError("");
        }}
        isOptional
        isDisabled={busy}
        status={titleTooLong ? { type: "error", message: t("keepTheTitleWithinCharacters", { limit: formatCount(TITLE_MAX) }) } : undefined}
      />
      {approvedVersions.length > 0 && (
        <Selector
          label={t("startingEntries")}
          options={copyOptions}
          value={copyFromId}
          onChange={(value) => {
            setCopyFromId(value ?? "");
            requestIdRef.current = createRequestId("soa-draft");
            setError("");
          }}
          isDisabled={busy}
        />
      )}
    </FormDialog>
  );
}

export default function SoaSection({
  access,
  route,
  soaSummary,
  canManageSoa,
  newDraftRequested,
  approveRequested,
  onClearExternalRequests,
  onNavigate,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: Iso27001Route;
  soaSummary: Pick<Iso27001SoaSummary, "activeDraft" | "latestApproved" | "canSeedFromAdopted">;
  canManageSoa: boolean;
  newDraftRequested: boolean;
  approveRequested: boolean;
  onClearExternalRequests: () => void;
  onNavigate: (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t, i18n } = useTranslation("incidents-actions-registers");
  const incompletePdf = useIncompletePdf();
  const narrow = useIsNarrow();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [entryFilter, setEntryFilter] = useState<EntryFilter>("all");
  const [searchTerm, setSearchTerm] = useState("");
  const [startAgainOpen, setStartAgainOpen] = useState(false);
  const [newDraftOpen, setNewDraftOpen] = useState(false);
  const [approveOpen, setApproveOpen] = useState(false);
  const [seeding, setSeeding] = useState(false);
  const [exportingId, setExportingId] = useState<string | null>(null);
  const seedControllerRef = useRef<AbortController | null>(null);
  const exportControllerRef = useRef<AbortController | null>(null);
  const seedRequestIdRef = useRef<string | null>(null);
  const rowLinkRefs = useRef<Map<string, HTMLElement>>(new Map());
  const selectedTriggerRef = useRef<HTMLElement | null>(null);
  const scopeKey = `${access.workspaceId}:${access.memberId}`;
  const selectedCode = route.entry;

  useEffect(() => {
    seedRequestIdRef.current = null;
    setSeeding(false);
    setExportingId(null);
    return () => {
      seedControllerRef.current?.abort();
      seedControllerRef.current = null;
      exportControllerRef.current?.abort();
      exportControllerRef.current = null;
    };
  }, [scopeKey]);

  const versionsQuery = useQuery(iso27001SoaListQuery(access, true));
  const versions = versionsQuery.data ?? [];

  const draftFromList = useMemo(
    () => (versionsQuery.data !== undefined
      ? versions.find((v) => v.status === "draft") ?? null
      : soaSummary.activeDraft),
    [versionsQuery.data, versions, soaSummary.activeDraft],
  );
  const approvedVersions = useMemo(
    () => versions.filter((v) => v.status === "approved"),
    [versions, t],
  );

  const resolvedVersionId = useMemo(() => {
    if (route.version) return route.version;
    if (draftFromList) return draftFromList.id;
    return soaSummary.latestApproved?.id ?? versions[0]?.id ?? null;
  }, [route.version, versions, draftFromList, soaSummary.latestApproved]);

  const detailQuery = useQuery(iso27001SoaDetailQuery(access, resolvedVersionId));
  const detail = detailQuery.data;
  const isVersionNotFound = Boolean(route.version && isNotFoundError(detailQuery.error));
  const hasAnyVersion = versions.length > 0 || Boolean(soaSummary.activeDraft || soaSummary.latestApproved);
  const activeDraft = useMemo(() => {
    if (detail?.version.status === "draft") return detail.version;
    return draftFromList;
  }, [detail?.version, draftFromList]);
  const currentVersion = (detail && detail.version.id === resolvedVersionId ? detail.version : null)
    ?? versions.find((v) => v.id === resolvedVersionId)
    ?? null;

  useEffect(() => {
    if (newDraftRequested) {
      setNewDraftOpen(true);
      onClearExternalRequests();
    }
  }, [newDraftRequested, onClearExternalRequests]);

  useEffect(() => {
    if (approveRequested && activeDraft) {
      if (resolvedVersionId !== activeDraft.id) {
        onNavigate({ section: "soa", version: activeDraft.id, entry: null }, true);
      }
      setApproveOpen(true);
      onClearExternalRequests();
    } else if (approveRequested) {
      onClearExternalRequests();
    }
  }, [approveRequested, activeDraft, resolvedVersionId, onNavigate, onClearExternalRequests]);

  const selectedEntry = useMemo(
    () => (selectedCode && detail ? detail.entries.find((e) => e.annexACode === selectedCode) ?? null : null),
    [selectedCode, detail],
  );
  const activeSoaEntry = useMemo(
    () => (selectedEntry && currentVersion ? { version: currentVersion, entry: selectedEntry } : null),
    [currentVersion, selectedEntry],
  );

  useEffect(() => {
    if (selectedCode) {
      const link = rowLinkRefs.current.get(selectedCode) ?? null;
      if (link) selectedTriggerRef.current = link;
    }
  }, [selectedCode, detail]);

  function clearFilters() {
    setSearchTerm("");
    setEntryFilter("all");
    onNavigate({ domain: null }, true);
  }

  const filteredEntries = useMemo(() => {
    const entries = detail?.entries ?? [];
    const term = searchTerm.trim().toLowerCase();
    return entries.filter((entry) => {
      if (route.domain && entry.domain !== route.domain) return false;
      if (entryFilter === "applicable" && !entry.applicable) return false;
      if (entryFilter === "excluded" && entry.applicable) return false;
      if (entryFilter === "needs_justification" && (entry.applicable || Boolean(entry.justification?.trim()))) {
        return false;
      }
      if (entryFilter === "suggested_exclusion" && !entry.suggestedExclusion) return false;
      if (term) {
        const hay = `${entry.annexACode} ${entry.annexATitle} ${entry.justification ?? ""} ${entry.linkedControls.map((c) => c.controlTitle).join(" ")}`.toLowerCase();
        if (!hay.includes(term)) return false;
      }
      return true;
    });
  }, [detail?.entries, route.domain, entryFilter, searchTerm]);

  const versionOptions = useMemo(
    () =>
      versions.map((ver) => ({
        value: ver.id,
        label: t("versionOption", { number: formatCount(ver.versionNumber), status: ver.status === "draft" ? t("draft") : t("approvedStatus"), title: ver.title }),
      })),
    [versions, t],
  );

  async function handleSeedFromAdopted() {
    if (seeding) return;
    seedControllerRef.current?.abort();
    const controller = new AbortController();
    seedControllerRef.current = controller;
    const requestId = seedRequestIdRef.current ?? (seedRequestIdRef.current = createRequestId("soa-seed"));
    setSeeding(true);
    try {
      const created = await seedIso27001SoaFromAdopted(
        access,
        null,
        requestId,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      seedRequestIdRef.current = null;
      queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, created.version.id), created);
      upsertSoaHeaderInCache(queryClient, access, created.version);
      invalidateSoaQueries(queryClient, access, created.version.id);
      onNavigate({ section: "soa", version: created.version.id, entry: null }, true);
      toast.done(t("draftVSeededFromAdoptedISOControls", { versionNumber: formatCount(created.version.versionNumber) }));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        seedRequestIdRef.current = null;
        onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      const status = failure instanceof ApiError ? failure.status : undefined;
      if (
        code === "iso27001_no_adopted_controls"
        || code === "iso27001_soa_draft_already_exists"
        || code === "request_id_reused"
        || status === 400
        || status === 403
      ) {
        seedRequestIdRef.current = null;
      }
      if (code === "iso27001_no_adopted_controls") {
        toast.failed(t("adoptISO27001StarterControlsBeforeSeeding"));
      } else if (code === "iso27001_soa_draft_already_exists") {
        toast.failed(t("anActiveStatementOfApplicabilityDraftAlready"));
        invalidateSoaQueries(queryClient, access);
      } else {
        toast.failed(t("couldNotSeedTheStatementOfApplicability"));
      }
    } finally {
      if (seedControllerRef.current === controller) {
        seedControllerRef.current = null;
        if (!controller.signal.aborted) setSeeding(false);
      }
    }
  }

  async function handleExport(ver: Iso27001SoaHeader, format: Iso27001SoaFormat, allowMissingCharacters = false) {
    if (exportingId) return;
    exportControllerRef.current?.abort();
    const controller = new AbortController();
    exportControllerRef.current = controller;
    setExportingId(ver.id);
    try {
      const downloaded = await exportIso27001SoaVersion(
        access, ver.id, ver.versionNumber, format, i18n.language, controller.signal, allowMissingCharacters,
      );
      if (controller.signal.aborted) return;
      saveBlob(downloaded.blob, downloaded.filename);
      toast.done(t("statementOfApplicabilityVExported", { versionNumber: formatCount(ver.versionNumber) }));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (!incompletePdf.offer(failure, () => void handleExport(ver, format, true))) {
        toast.failed(downloadFailureText(failure, t("couldNotExportTheStatementOfApplicability")));
      }
    } finally {
      if (exportControllerRef.current === controller) {
        exportControllerRef.current = null;
        if (!controller.signal.aborted) setExportingId(null);
      }
    }
  }

  function exportMenu(ver: Iso27001SoaHeader, variant: "secondary" | "ghost") {
    return (
      <DropdownMenu
        button={{ label: t("exportAction"), variant, isLoading: exportingId === ver.id }}
        hasChevron
        alignment="end"
      >
        <DropdownMenuItem label={t("downloadFormat", { name: t("pdf") })} onClick={() => void handleExport(ver, "pdf")} />
        <DropdownMenuItem label={t("downloadFormat", { name: t("docx") })} onClick={() => void handleExport(ver, "docx")} />
        <DropdownMenuItem label={t("exportJSON")} onClick={() => void handleExport(ver, "json")} />
      </DropdownMenu>
    );
  }

  function handleOpenEntry(event: MouseEvent<HTMLElement>, code: string) {
    if (!isPlainLinkClick(event)) return;
    event.preventDefault();
    event.currentTarget.focus();
    selectedTriggerRef.current = event.currentTarget;
    onNavigate({ section: "soa", entry: code }, { replace: route.entry !== null });
  }

  function registerRowLink(code: string) {
    return (node: HTMLElement | null) => {
      if (node) rowLinkRefs.current.set(code, node);
      else rowLinkRefs.current.delete(code);
    };
  }

  const entryColumns: TableColumn<Iso27001SoaEntry>[] = [
    {
      key: "code",
      header: t("controlLabel"),
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (entry) => {
        const note = entry.suggestedExclusion
          ? t("suggestedExclusionAwaitingReview")
          : !entry.applicable && !entry.justification?.trim()
            ? t("justificationRequiredBeforeApproval")
            : null;
        const href = iso27001Href({
          ...route,
          section: "soa",
          version: route.version,
          entry: entry.annexACode,
        });
        return (
          <ItemLines
            lead={(
              <Link
                ref={registerRowLink(entry.annexACode)}
                href={href}
                aria-current={selectedCode === entry.annexACode ? "true" : undefined}
                onClick={(event) => handleOpenEntry(event, entry.annexACode)}
              >
                <RequirementCode>{entry.annexACode}</RequirementCode> {entry.annexATitle}
              </Link>
            )}
            supporting={note ?? undefined}
          />
        );
      },
    },
    {
      key: "applicability",
      header: t("applies"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (entry) => (
        <Text>{entry.applicable ? t("applicableStatus") : t("excludedStatus")}</Text>
      ),
    },
    {
      key: "implementation",
      header: t("status"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (entry) => (
        <Text color={entry.implementationStatus ? undefined : "secondary"}>
          {implementationStatusLabel(entry.implementationStatus)}
        </Text>
      ),
    },
    {
      key: "linkedControls",
      header: t("linked"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (entry) => (
        <Text hasTabularNumbers color={entry.linkedControls.length === 0 && entry.applicable ? "secondary" : undefined}>
          {entry.linkedControls.length === 0
            ? t("none")
            : t("controlCount", { count: entry.linkedControls.length, length: formatCount(entry.linkedControls.length) })}
        </Text>
      ),
    },
    {
      key: "justification",
      header: t("justification"),
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (entry) => (
        <Text color={entry.justification ? "secondary" : undefined}>
          {entry.justification
            ? entry.justification.length > 90
              ? `${entry.justification.slice(0, 90)}…`
              : entry.justification
            : entry.applicable
              ? "—"
              : t("missingJustification")}
        </Text>
      ),
    },
  ];

  const narrowEntryColumns: TableColumn<Iso27001SoaEntry>[] = [
    {
      key: "code",
      header: t("controlLabel"),
      renderCell: (entry) => {
        const note = entry.suggestedExclusion
          ? t("suggestedExclusionAwaitingReview")
          : !entry.applicable && !entry.justification?.trim()
            ? t("justificationRequiredBeforeApproval")
            : null;
        const href = iso27001Href({
          ...route,
          section: "soa",
          version: route.version,
          entry: entry.annexACode,
        });
        return (
          <ItemLines
            lead={(
              <Link
                ref={registerRowLink(entry.annexACode)}
                href={href}
                aria-current={selectedCode === entry.annexACode ? "true" : undefined}
                onClick={(event) => handleOpenEntry(event, entry.annexACode)}
              >
                <RequirementCode>{entry.annexACode}</RequirementCode> {entry.annexATitle}
              </Link>
            )}
            supporting={(
              <InlineFacts>
                <InlineFact>{entry.applicable ? t("applicableStatus") : t("excludedStatus")}</InlineFact>
                <InlineFact>{implementationStatusLabel(entry.implementationStatus)}</InlineFact>
                <InlineFact>
                  {t("controlCount", { count: entry.linkedControls.length, length: formatCount(entry.linkedControls.length) })}
                </InlineFact>
              </InlineFacts>
            )}
            body={note ? <Text type="supporting" color="secondary">{note}</Text> : undefined}
          />
        );
      },
    },
  ];

  const versionHistoryColumns: TableColumn<Iso27001SoaHeader>[] = [
    {
      key: "version",
      header: t("versionColumn"),
      width: proportional(2.0, { minWidth: 0 }),
      renderCell: (ver) => (
        <ItemLines
          lead={(
            <Link
              href={iso27001Href({ ...route, section: "soa", version: ver.id, entry: null })}
              aria-current={ver.id === resolvedVersionId ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                onNavigate({ section: "soa", version: ver.id, entry: null }, true);
              }}
            >
              {t("versionTitle", { number: formatCount(ver.versionNumber), title: ver.title })}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>{t("applicableTotal", { total: formatCount(ver.applicableCount) })}</InlineFact>
              <InlineFact>{t("excludedTotal", { total: formatCount(ver.excludedCount) })}</InlineFact>
              {ver.singleOperator && <InlineFact>{translate("withoutApprover")}</InlineFact>}
            </InlineFacts>
          )}
        />
      ),
    },
    {
      key: "status",
      header: t("status"),
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (ver) => (
        <RegisterLifecycle kind="record" state={ver.status === "approved" ? "approved" : "draft"} />
      ),
    },
    {
      key: "approved",
      header: t("approvedStatus"),
      width: proportional(1.6, { minWidth: 0 }),
      renderCell: (ver) => (
        ver.approvedAt ? (
          <TightStack>
            <Person person={ver.approvedBy} inline />
            <Text type="supporting" color="secondary">
              <DateText value={ver.approvedAt} withTime />
            </Text>
          </TightStack>
        ) : (
          <Text color="secondary">{t("notYetApproved")}</Text>
        )
      ),
    },
    {
      key: "actions",
      header: t("actions"),
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (ver) => (
        <Actions>
          <Button
            label={t("view")}
            variant="ghost"
            onClick={() => {
              onNavigate({ section: "soa", version: ver.id, entry: null }, true);
            }}
          />
          {canManageSoa && ver.status === "approved" && exportMenu(ver, "ghost")}
        </Actions>
      ),
    },
  ];

  const narrowVersionHistoryColumns: TableColumn<Iso27001SoaHeader>[] = [
    {
      key: "version",
      header: t("versionColumn"),
      renderCell: (ver) => (
        <ItemLines
          lead={(
            <Link
              href={iso27001Href({ ...route, section: "soa", version: ver.id, entry: null })}
              aria-current={ver.id === resolvedVersionId ? "true" : undefined}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                onNavigate({ section: "soa", version: ver.id, entry: null }, true);
              }}
            >
              {t("versionTitle", { number: formatCount(ver.versionNumber), title: ver.title })}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>
                <RegisterLifecycle kind="record" state={ver.status === "approved" ? "approved" : "draft"} size="supporting" />
              </InlineFact>
              {ver.approvedAt && (
                <InlineFact>
                  <DateText value={ver.approvedAt} />
                </InlineFact>
              )}
              {ver.singleOperator && <InlineFact>{translate("withoutApprover")}</InlineFact>}
            </InlineFacts>
          )}
        />
      ),
    },
  ];

  return (
    <>
      {isVersionNotFound ? (
        <AstryxEmptyState
          headingLevel={2}
          title={t("statementOfApplicabilityVersionNotFound")}
          description={t("theRequestedStatementOfApplicabilityVersionIs")}
          actions={(
            <Button
              label={hasAnyVersion ? t("showLatestVersion") : t("clearVersion")}
              variant="secondary"
              onClick={() => {
                onNavigate({ section: "soa", version: null, entry: null }, true);
              }}
            />
          )}
        />
      ) : (versionsQuery.isLoading && versions.length === 0 && !detail) || (Boolean(route.version) && detailQuery.isLoading && !detail && versions.length === 0) ? (
        <RegionSkeleton label={t("loadingStatementOfApplicabilityVersions")} rows={4} />
      ) : versionsQuery.isError && versions.length === 0 && !detail ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadStatementOfApplicabilityVersions")}
          onRetry={() => void versionsQuery.refetch()}
        />
      ) : versions.length === 0 && !detail && !detailQuery.isError ? (
        <EmptyState
          headingLevel={2}
          variant="first-use"
          hint={t("createA93ControlAnnexADraft")}
          action={canManageSoa && soaSummary.canSeedFromAdopted ? (
            <Button label={t("newDraft")} variant="secondary" onClick={() => setNewDraftOpen(true)} />
          ) : undefined}
        >
          {t("noISO27001StatementOfApplicabilityYet")}</EmptyState>
      ) : (
        <>
          {currentVersion && <StatementOutcome standing={soaStanding(currentVersion)} />}
          <Region
            title={t("versionColumn")}
            description={t("everyVersionRecordsAll93ISOIEC")}
            actions={
              (canManageSoa && !activeDraft && soaSummary.canSeedFromAdopted) || (canManageSoa && currentVersion?.status === "approved") ? (
                <Actions>
                  {canManageSoa && !activeDraft && soaSummary.canSeedFromAdopted && (
                    <Button
                      label={t("startSoAAgainFromAdoptedISOControls")}
                      variant="secondary"
                      isLoading={seeding}
                      onClick={() => setStartAgainOpen(true)}
                    />
                  )}
                  {canManageSoa && currentVersion?.status === "approved" && exportMenu(currentVersion, "secondary")}
                </Actions>
              ) : undefined
            }
          >
            <FilterBar overflowLabels={overflowLabels} label={t("selectStatementOfApplicabilityVersion")}>
              <FilterSelector
                label={t("statementOfApplicabilityVersion")}
                isScope
                options={versionOptions}
                value={resolvedVersionId ?? ""}
                onChange={(value) => {
                  if (value) {
                    onNavigate({ section: "soa", version: value, entry: null }, true);
                  }
                }}
              />
            </FilterBar>

            {currentVersion && (
              <Facts placement="page" aria-label={t("selectedSoAVersionSummary")}>
                <MetadataListItem label={t("status")}>
                  <TightStack>
                    <RegisterLifecycle
                      kind="record"
                      state={currentVersion.status === "approved" ? "approved" : "draft"}
                    />
                    {currentVersion.singleOperator && (
                      <Text type="supporting" color="secondary">{translate("withoutApprover")}</Text>
                    )}
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label={t("applicableExcluded")}>
                  <Text hasTabularNumbers>
                    {t("applicabilityTotals", { included: formatCount(currentVersion.applicableCount), excluded: formatCount(currentVersion.excludedCount) })}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("missingJustifications")}>
                  <Text hasTabularNumbers>{formatCount(currentVersion.missingJustificationCount)}</Text>
                </MetadataListItem>
                <MetadataListItem label={currentVersion.status === "approved" ? t("approvedBy") : t("lastUpdatedBy")}>
                  <TightStack>
                    <Person person={currentVersion.status === "approved" ? currentVersion.approvedBy : currentVersion.updatedBy} inline />
                    <Text type="supporting" color="secondary">
                      <DateText
                        value={currentVersion.status === "approved" && currentVersion.approvedAt
                          ? currentVersion.approvedAt
                          : currentVersion.updatedAt}
                        withTime
                      />
                    </Text>
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label={currentVersion.contentDigest ? t("contentFingerprint") : t("revisionColumn")}>
                  {currentVersion.contentDigest ? (
                    <MachineText title={currentVersion.contentDigest}>
                      {truncateMiddle(currentVersion.contentDigest)}
                    </MachineText>
                  ) : (
                    <Text hasTabularNumbers>{t("revisionNumberLabel", { revision: formatCount(currentVersion.revision) })}</Text>
                  )}
                </MetadataListItem>
              </Facts>
            )}
          </Region>

          <Region
            isDescriptionShown
            title={t("annexAControls")}
            meta={detail ? formatCount(detail.entries.length) : undefined}
            description={
              currentVersion?.status === "draft"
                ? canManageSoa ? t("selectAnyRowToRecordApplicabilityJustification") : undefined
                : t("approvedVersionEntriesAreImmutableSelectAny")
            }
          >
            <FilterBar overflowLabels={overflowLabels}
              label={t("filterAnnexAControls")}
              count={detail && filteredEntries.length !== detail.entries.length ? t("ofControls", { length: formatCount(filteredEntries.length), length2: formatCount(detail.entries.length) }) : undefined}
            >
              <TextInput
                label={t("searchAnnexAControls")}
                isLabelHidden
                placeholder={narrow ? t("search") : t("searchCodeTitleOrControl")}
                type="search"
                startIcon="search"
                value={searchTerm}
                onChange={setSearchTerm}
              />
              <Selector
                label={t("domain")}
                isLabelHidden
                options={DOMAIN_OPTIONS}
                value={route.domain ?? ""}
                onChange={(value) => {
                  const nextDomain = value === "A.5" || value === "A.6" || value === "A.7" || value === "A.8"
                    ? (value as AnnexADomain)
                    : null;
                  onNavigate({ domain: nextDomain }, true);
                }}
              />
              <FilterSelector
                label={t("applicabilityFilter")}
                isLabelHidden
                showsRestingOption
                options={ENTRY_FILTER_OPTIONS}
                value={entryFilter}
                defaultValue="all"
                onChange={(value) => {
                  if (
                    value === "all"
                    || value === "applicable"
                    || value === "excluded"
                    || value === "needs_justification"
                    || value === "suggested_exclusion"
                  ) {
                    setEntryFilter(value);
                  }
                }}
              />
            </FilterBar>

            {detailQuery.isLoading && !detail ? (
              <RegionSkeleton label={t("loadingAnnexAEntries")} rows={6} />
            ) : detailQuery.isError && !detail ? (
              <PageFailure
                kind="load"
                title={t("couldNotLoadStatementOfApplicabilityEntries")}
                onRetry={() => void detailQuery.refetch()}
              />
            ) : (
              <RegisterTable<Iso27001SoaEntry>
                kind="records"
                aria-label={t("iso27001AnnexAStatementOfApplicability")}
                data={filteredEntries}
                idKey="annexACode"
                columns={entryColumns}
                narrowColumns={narrowEntryColumns}
                emptyState={(
                  <EmptyState
                    variant="no-results"
                    placement="region"
                    action={(
                      <Button
                        label={t("clearFilters")}
                        variant="secondary"
                        onClick={clearFilters}
                      />
                    )}
                  >
                    {t("noAnnexAControlsMatch")}</EmptyState>
                )}
              />
            )}
            {detail && <FilterFooter total={detail.entries.length} matching={filteredEntries.length} onClear={filteredEntries.length ? clearFilters : undefined} />}
          </Region>

          {versions.length > 1 && (
            <Region
              title={t("versionHistory")}
            >
              <RegisterTable<Iso27001SoaHeader>
                kind="records"
                aria-label={t("statementOfApplicabilityVersionHistory")}
                data={versions}
                idKey="id"
                columns={versionHistoryColumns}
                narrowColumns={narrowVersionHistoryColumns}
              />
            </Region>
          )}
        </>
      )}

      {incompletePdf.dialog}

      <ConfirmDialog
        isOpen={startAgainOpen}
        title={t("startSoAAgainTitle")}
        description={t("startSoAAgainConsequence")}
        actionLabel={t("startSoAAgain")}
        onClose={() => setStartAgainOpen(false)}
        onConfirm={() => {
          setStartAgainOpen(false);
          void handleSeedFromAdopted();
        }}
      />

      <OverlayPresence value={newDraftOpen}>
        <NewDraftDialog
          access={access}
          approvedVersions={approvedVersions}
          onCreated={(created) => {
            setNewDraftOpen(false);
            queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, created.version.id), created);
            upsertSoaHeaderInCache(queryClient, access, created.version);
            invalidateSoaQueries(queryClient, access, created.version.id);
            onNavigate({ section: "soa", version: created.version.id, entry: null }, true);
            toast.done(t("draftVCreated", { versionNumber: formatCount(created.version.versionNumber) }));
          }}
          onClose={() => setNewDraftOpen(false)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={approveOpen && activeDraft ? activeDraft : null}>
        {(activeVersion) => (
          <SoaApproveDialog
            key={activeVersion.id}
            access={access}
            version={activeVersion}
            onApproved={(approved) => {
              setApproveOpen(false);
              queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, approved.version.id), approved);
              upsertSoaHeaderInCache(queryClient, access, approved.version);
              invalidateSoaQueries(queryClient, access, approved.version.id);
              toast.done(t("statementOfApplicabilityVApproved", { versionNumber: formatCount(approved.version.versionNumber) }));
            }}
            onReload={() => {
              void detailQuery.refetch();
              void versionsQuery.refetch();
            }}
            onClose={() => setApproveOpen(false)}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={activeSoaEntry}>
        {(active) => (
          <SoaEntryDrawer
            key={`${active.version.id}:${active.entry.annexACode}`}
            access={access}
            version={active.version}
            entry={active.entry}
            canManage={canManageSoa}
            returnFocusFallbackRef={selectedTriggerRef}
            onSaved={(updated, message) => {
              onNavigate({ section: "soa", entry: null }, { unwindPeek: true });
              queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, updated.version.id), updated);
              upsertSoaHeaderInCache(queryClient, access, updated.version);
              invalidateSoaQueries(queryClient, access, updated.version.id);
              toast.done(message);
            }}
            onClose={() => onNavigate({ section: "soa", entry: null }, { unwindPeek: true })}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
    </>
  );
}
