import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { NO_INDEPENDENT_APPROVER } from "../check-exceptions/approvalMark";
import { ApiError, apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  Facts,
  FilterBar,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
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
  triggerFileDownload,
  type Iso27001SoaDetail,
  type Iso27001SoaEntry,
  type Iso27001SoaHeader,
  type Iso27001SoaSummary,
} from "./transport";

type EntryFilter = "all" | "applicable" | "excluded" | "needs_justification" | "suggested_exclusion";

const DOMAIN_OPTIONS = [
  { value: "", label: "All domains" },
  { value: "A.5", label: ANNEX_A_DOMAIN_LABELS["A.5"] },
  { value: "A.6", label: ANNEX_A_DOMAIN_LABELS["A.6"] },
  { value: "A.7", label: ANNEX_A_DOMAIN_LABELS["A.7"] },
  { value: "A.8", label: ANNEX_A_DOMAIN_LABELS["A.8"] },
];

const ENTRY_FILTER_OPTIONS = [
  { value: "all", label: "All controls" },
  { value: "applicable", label: "Applicable" },
  { value: "excluded", label: "Excluded" },
  { value: "needs_justification", label: "Needs justification" },
  { value: "suggested_exclusion", label: "Suggested exclusion" },
];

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
  const [title, setTitle] = useState("ISO/IEC 27001:2022 Statement of Applicability");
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
      { value: "", label: "Start blank (all 93 Annex A controls applicable)" },
      ...approvedVersions.map((ver) => ({
        value: ver.id,
        label: `Copy from v${ver.versionNumber} — ${ver.title}`,
      })),
    ],
    [approvedVersions],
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
        setError("An active Statement of Applicability draft already exists. Edit or approve it first.");
        return;
      }
      if (code === "request_id_reused") {
        requestIdRef.current = createRequestId("soa-draft");
      }
      setError("Could not create a new Statement of Applicability draft. Try again.");
    } finally {
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }

  return (
    <FormDialog
      title="New Statement of Applicability draft"
      subtitle="Creates an editable 93-control ISO/IEC 27001:2022 Annex A draft."
      isOpen
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Create draft"
      isSubmitting={busy}
      error={error || undefined}
      disabledReason={titleTooLong ? `Keep the title within ${TITLE_MAX} characters.` : undefined}
    >
      <TextInput
        label="Draft title"
        value={title}
        onChange={(value) => {
          setTitle(value);
          requestIdRef.current = createRequestId("soa-draft");
          setError("");
        }}
        isOptional
        isDisabled={busy}
        status={titleTooLong ? { type: "error", message: `Keep the title within ${TITLE_MAX} characters.` } : undefined}
      />
      {approvedVersions.length > 0 && (
        <Selector
          label="Starting entries"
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
  soaSummary: Iso27001SoaSummary;
  canManageSoa: boolean;
  newDraftRequested: boolean;
  approveRequested: boolean;
  onClearExternalRequests: () => void;
  onNavigate: (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [entryFilter, setEntryFilter] = useState<EntryFilter>("all");
  const [searchTerm, setSearchTerm] = useState("");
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
    [versions],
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

  useEffect(() => {
    const err = versionsQuery.error ?? detailQuery.error;
    if (isAuthError(err)) {
      onAccessChange(err);
    }
  }, [versionsQuery.error, detailQuery.error, onAccessChange]);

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
        label: `v${ver.versionNumber} · ${ver.status === "draft" ? "Draft" : "Approved"} — ${ver.title}`,
      })),
    [versions],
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
      toast.done(`Draft v${created.version.versionNumber} seeded from adopted ISO controls.`);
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
        toast.failed("Adopt ISO 27001 starter controls before seeding from adopted controls.");
      } else if (code === "iso27001_soa_draft_already_exists") {
        toast.failed("An active Statement of Applicability draft already exists.");
        invalidateSoaQueries(queryClient, access);
      } else {
        toast.failed("Could not seed the Statement of Applicability from adopted controls.");
      }
    } finally {
      if (seedControllerRef.current === controller) {
        seedControllerRef.current = null;
        if (!controller.signal.aborted) setSeeding(false);
      }
    }
  }

  async function handleExport(ver: Iso27001SoaHeader) {
    if (exportingId) return;
    exportControllerRef.current?.abort();
    const controller = new AbortController();
    exportControllerRef.current = controller;
    setExportingId(ver.id);
    try {
      const downloaded = await exportIso27001SoaVersion(access, ver.id, ver.versionNumber, controller.signal);
      if (controller.signal.aborted) return;
      triggerFileDownload(downloaded.blob, downloaded.filename);
      toast.done(`Statement of Applicability v${ver.versionNumber} exported.`);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      toast.failed("Could not export the Statement of Applicability.");
    } finally {
      if (exportControllerRef.current === controller) {
        exportControllerRef.current = null;
        if (!controller.signal.aborted) setExportingId(null);
      }
    }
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
      header: "Control",
      width: proportional(2.4, { minWidth: 180 }),
      renderCell: (entry) => {
        const note = entry.suggestedExclusion
          ? "Suggested exclusion awaiting review"
          : !entry.applicable && !entry.justification?.trim()
            ? "Justification required before approval"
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
                <MachineText as="span">{entry.annexACode}</MachineText> {entry.annexATitle}
              </Link>
            )}
            supporting={note ?? undefined}
          />
        );
      },
    },
    {
      key: "applicability",
      header: "Applies",
      width: pixel(96),
      renderCell: (entry) => (
        <Text>{entry.applicable ? "Applicable" : "Excluded"}</Text>
      ),
    },
    {
      key: "implementation",
      header: "Status",
      width: pixel(128),
      renderCell: (entry) => (
        <Text color={entry.implementationStatus ? undefined : "secondary"}>
          {implementationStatusLabel(entry.implementationStatus)}
        </Text>
      ),
    },
    {
      key: "linkedControls",
      header: "Linked",
      width: pixel(96),
      renderCell: (entry) => (
        <Text hasTabularNumbers color={entry.linkedControls.length === 0 && entry.applicable ? "secondary" : undefined}>
          {entry.linkedControls.length === 0
            ? "None"
            : `${entry.linkedControls.length} ${entry.linkedControls.length === 1 ? "control" : "controls"}`}
        </Text>
      ),
    },
    {
      key: "justification",
      header: "Justification",
      width: proportional(1.6, { minWidth: 140 }),
      renderCell: (entry) => (
        <Text color={entry.justification ? "secondary" : undefined}>
          {entry.justification
            ? entry.justification.length > 90
              ? `${entry.justification.slice(0, 90)}…`
              : entry.justification
            : entry.applicable
              ? "—"
              : "Missing justification"}
        </Text>
      ),
    },
  ];

  const narrowEntryColumns: TableColumn<Iso27001SoaEntry>[] = [
    {
      key: "code",
      header: "Control",
      renderCell: (entry) => {
        const note = entry.suggestedExclusion
          ? "Suggested exclusion awaiting review"
          : !entry.applicable && !entry.justification?.trim()
            ? "Justification required before approval"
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
                <MachineText as="span">{entry.annexACode}</MachineText> {entry.annexATitle}
              </Link>
            )}
            supporting={(
              <InlineFacts>
                <InlineFact>{entry.applicable ? "Applicable" : "Excluded"}</InlineFact>
                <InlineFact>{implementationStatusLabel(entry.implementationStatus)}</InlineFact>
                <InlineFact>
                  {entry.linkedControls.length} {entry.linkedControls.length === 1 ? "control" : "controls"}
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
      header: "Version",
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
              Version {ver.versionNumber} — {ver.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>{ver.applicableCount} applicable</InlineFact>
              <InlineFact>{ver.excludedCount} excluded</InlineFact>
              {ver.singleOperator && <InlineFact>{NO_INDEPENDENT_APPROVER}</InlineFact>}
            </InlineFacts>
          )}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (ver) => (
        <LifecycleText kind="record" state={ver.status === "approved" ? "approved" : "draft"} />
      ),
    },
    {
      key: "approved",
      header: "Approved",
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
          <Text color="secondary">Not yet approved</Text>
        )
      ),
    },
    {
      key: "actions",
      header: "Actions",
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (ver) => (
        <Actions>
          <Button
            label="View"
            variant="ghost"
            onClick={() => {
              onNavigate({ section: "soa", version: ver.id, entry: null }, true);
            }}
          />
          {ver.status === "approved" && (
            <Button
              label="Export JSON"
              variant="ghost"
              isLoading={exportingId === ver.id}
              onClick={() => void handleExport(ver)}
            />
          )}
        </Actions>
      ),
    },
  ];

  const narrowVersionHistoryColumns: TableColumn<Iso27001SoaHeader>[] = [
    {
      key: "version",
      header: "Version",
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
              Version {ver.versionNumber} — {ver.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>
                <LifecycleText kind="record" state={ver.status === "approved" ? "approved" : "draft"} size="supporting" />
              </InlineFact>
              {ver.approvedAt && (
                <InlineFact>
                  <DateText value={ver.approvedAt} />
                </InlineFact>
              )}
              {ver.singleOperator && <InlineFact>{NO_INDEPENDENT_APPROVER}</InlineFact>}
            </InlineFacts>
          )}
        />
      ),
    },
  ];

  return (
    <>
      {isVersionNotFound ? (
        <EmptyState
          headingLevel={2}
          title="Statement of Applicability version not found"
          description="The requested Statement of Applicability version is unavailable in this workspace."
          actions={(
            <Button
              label={hasAnyVersion ? "Show latest version" : "Clear version"}
              variant="secondary"
              onClick={() => {
                onNavigate({ section: "soa", version: null, entry: null }, true);
              }}
            />
          )}
        />
      ) : (versionsQuery.isLoading && versions.length === 0 && !detail) || (Boolean(route.version) && detailQuery.isLoading && !detail && versions.length === 0) ? (
        <RegionSkeleton label="Loading Statement of Applicability versions" rows={4} />
      ) : versionsQuery.isError && versions.length === 0 && !detail ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load Statement of Applicability versions"
          endContent={<Button label="Retry" variant="secondary" onClick={() => void versionsQuery.refetch()} />}
        />
      ) : versions.length === 0 && !detail && !detailQuery.isError ? (
        <EmptyState
          headingLevel={2}
          title="No ISO 27001 Statement of Applicability yet"
          description="Create a 93-control Annex A draft, or seed your first draft from adopted ISO 27001 starter controls."
          actions={canManageSoa && soaSummary.canSeedFromAdopted ? (
            <Button
              label="Start first SoA from adopted ISO controls"
              variant="secondary"
              isLoading={seeding}
              onClick={() => void handleSeedFromAdopted()}
            />
          ) : undefined}
        />
      ) : (
        <>
          <Region
            title="Active version"
            description="Every version records all 93 ISO/IEC 27001:2022 Annex A controls. Approved versions stay immutable and readable alongside any new draft."
            actions={
              (canManageSoa && !activeDraft && soaSummary.canSeedFromAdopted) || currentVersion?.status === "approved" ? (
                <Actions>
                  {canManageSoa && !activeDraft && soaSummary.canSeedFromAdopted && (
                    <Button
                      label="Start first SoA from adopted ISO controls"
                      variant="secondary"
                      isLoading={seeding}
                      onClick={() => void handleSeedFromAdopted()}
                    />
                  )}
                  {currentVersion?.status === "approved" && (
                    <Button
                      label="Export JSON"
                      variant="secondary"
                      isLoading={exportingId === currentVersion.id}
                      onClick={() => void handleExport(currentVersion)}
                    />
                  )}
                </Actions>
              ) : undefined
            }
          >
            <FilterBar label="Select Statement of Applicability version">
              <Selector
                label="Statement of Applicability version"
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
              <Facts placement="page" aria-label="Selected SoA version summary">
                <MetadataListItem label="Status">
                  <TightStack>
                    <LifecycleText
                      kind="record"
                      state={currentVersion.status === "approved" ? "approved" : "draft"}
                    />
                    {currentVersion.singleOperator && (
                      <Text type="supporting" color="secondary">{NO_INDEPENDENT_APPROVER}</Text>
                    )}
                  </TightStack>
                </MetadataListItem>
                <MetadataListItem label="Applicable / Excluded">
                  <Text hasTabularNumbers>
                    {currentVersion.applicableCount} applicable · {currentVersion.excludedCount} excluded
                  </Text>
                </MetadataListItem>
                <MetadataListItem label="Missing justifications">
                  <Text hasTabularNumbers>{currentVersion.missingJustificationCount}</Text>
                </MetadataListItem>
                <MetadataListItem label={currentVersion.status === "approved" ? "Approved by" : "Last updated by"}>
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
                <MetadataListItem label={currentVersion.contentDigest ? "Content fingerprint" : "Revision"}>
                  {currentVersion.contentDigest ? (
                    <MachineText title={currentVersion.contentDigest}>
                      {truncateMiddle(currentVersion.contentDigest)}
                    </MachineText>
                  ) : (
                    <Text hasTabularNumbers>Revision {currentVersion.revision}</Text>
                  )}
                </MetadataListItem>
              </Facts>
            )}
          </Region>

          <Region
            title="Annex A controls (93)"
            description={
              currentVersion?.status === "draft"
                ? "Select any row to record applicability, justification, implementation status, linked controls, or review suggested exclusions."
                : "Approved version entries are immutable. Select any row to inspect its justification and frozen control links."
            }
          >
            <FilterBar
              label="Filter Annex A controls"
              count={detail ? `Showing ${filteredEntries.length} of ${detail.entries.length} controls` : undefined}
            >
              <TextInput
                label="Search Annex A controls"
                isLabelHidden
                placeholder="Search code, title, or control"
                type="search"
                value={searchTerm}
                onChange={setSearchTerm}
              />
              <Selector
                label="Domain"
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
              <Selector
                label="Applicability filter"
                isLabelHidden
                options={ENTRY_FILTER_OPTIONS}
                value={entryFilter}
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
              <RegionSkeleton label="Loading Annex A entries" rows={6} />
            ) : detailQuery.isError && !detail ? (
              <Banner
                status="error"
                role="alert"
                title="Could not load Statement of Applicability entries"
                endContent={<Button label="Retry" variant="secondary" onClick={() => void detailQuery.refetch()} />}
              />
            ) : (
              <RegisterTable<Iso27001SoaEntry>
                kind="records"
                aria-label="ISO 27001 Annex A Statement of Applicability"
                data={filteredEntries}
                idKey="annexACode"
                columns={entryColumns}
                narrowColumns={narrowEntryColumns}
                emptyState={(
                  <EmptyState
                    isCompact
                    headingLevel={3}
                    title="No Annex A controls match"
                    description="Change or clear the filters to view all 93 Annex A controls."
                    actions={(
                      <Button
                        label="Clear filters"
                        variant="secondary"
                        onClick={() => {
                          setSearchTerm("");
                          setEntryFilter("all");
                          onNavigate({ domain: null }, true);
                        }}
                      />
                    )}
                  />
                )}
              />
            )}
          </Region>

          {versions.length > 1 && (
            <Region
              title="Version history"
              description="Earlier approved versions remain readable with their approval date and approver."
            >
              <RegisterTable<Iso27001SoaHeader>
                kind="records"
                aria-label="Statement of Applicability version history"
                data={versions}
                idKey="id"
                columns={versionHistoryColumns}
                narrowColumns={narrowVersionHistoryColumns}
              />
            </Region>
          )}
        </>
      )}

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
            toast.done(`Draft v${created.version.versionNumber} created.`);
          }}
          onClose={() => setNewDraftOpen(false)}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={approveOpen && activeDraft ? activeDraft : null}>
        {(activeVersion) => (
          <SoaApproveDialog
            key={`${activeVersion.id}:${activeVersion.revision}`}
            access={access}
            version={activeVersion}
            onApproved={(approved) => {
              setApproveOpen(false);
              queryClient.setQueryData(iso27001IsmsKeys.soaDetail(access, approved.version.id), approved);
              upsertSoaHeaderInCache(queryClient, access, approved.version);
              invalidateSoaQueries(queryClient, access, approved.version.id);
              toast.done(`Statement of Applicability v${approved.version.versionNumber} approved.`);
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
            onReload={() => {
              void detailQuery.refetch();
              void versionsQuery.refetch();
            }}
            onClose={() => onNavigate({ section: "soa", entry: null }, { unwindPeek: true })}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
    </>
  );
}
