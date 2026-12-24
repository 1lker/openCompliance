import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { clearToasts, useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, EmptyState, Facts, InlineFacts, InlineRow, ItemLines, PageFailure, RegisterTable } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { policyLanguageName } from "./secondText";
import {
  exportPolicyRevisionRoster,
  readPolicyRevisionRoster,
  type PolicyRosterResponse,
  type PolicyRosterRow,
} from "./transport";
import { saveBlob } from "../shared/download";

function todayUtcIso(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

function defaultAsOfDate(effectiveFrom: string, initialAsOf?: string): ISODateString {
  const candidate = initialAsOf && initialAsOf >= effectiveFrom ? initialAsOf : todayUtcIso();
  return (candidate < effectiveFrom ? effectiveFrom : candidate) as ISODateString;
}

export default function PolicyRosterDrawer({
  access,
  policyId,
  policyTitle,
  revision,
  effectiveFrom,
  initialAsOf,
  isOpen,
  onClose,
  onScopeError,
}: {
  access: WorkspaceAccess;
  policyId: string;
  policyTitle: string;
  revision: number;
  effectiveFrom: string;
  initialAsOf?: string;
  isOpen: boolean;
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const targetKey = `${policyId}:${revision}:${effectiveFrom}:${initialAsOf ?? ""}`;
  const [asOfOverride, setAsOfOverride] = useState<{ target: string; date: ISODateString } | null>(null);
  const [dateRejectedState, setDateRejectedState] = useState<{ target: string; rejected: boolean } | null>(null);
  const [loadedRoster, setLoadedRoster] = useState<{ key: string; data: PolicyRosterResponse } | null>(null);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const [errorKey, setErrorKey] = useState("");
  const errorMessage = errorKey && t(errorKey);
  const [exporting, setExporting] = useState<"csv" | "json" | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const exportAbortRef = useRef<AbortController | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  const asOfOn =
    asOfOverride && asOfOverride.target === targetKey
      ? asOfOverride.date
      : defaultAsOfDate(effectiveFrom, initialAsOf);
  const dateRejected = Boolean(dateRejectedState && dateRejectedState.target === targetKey && dateRejectedState.rejected);
  const activeRosterKey = `${policyId}:${revision}:${asOfOn}`;
  const roster =
    status === "ready" && loadedRoster && loadedRoster.key === activeRosterKey
      ? loadedRoster.data
      : null;

  useEffect(() => {
    if (isOpen) clearToasts();
  }, [isOpen, targetKey]);

  useEffect(() => {
    if (!isOpen) {
      exportAbortRef.current?.abort();
      exportAbortRef.current = null;
      setExporting(null);
      setAsOfOverride(null);
      setDateRejectedState(null);
    }
  }, [isOpen]);

  useEffect(() => () => {
    exportAbortRef.current?.abort();
    exportAbortRef.current = null;
  }, []);

  const load = useCallback(() => {
    if (!isOpen || dateRejected || !asOfOn) return;
    if (asOfOn < effectiveFrom) {
      setStatus("error");
      setErrorKey("policies.selectEffectiveDate");
      return;
    }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setStatus("loading");
    setErrorKey("");
    const requestKey = activeRosterKey;

    void readPolicyRevisionRoster(access, policyId, revision, { asOf: asOfOn }, withRequestTimeout(controller.signal)).then(
      (data) => {
        if (controller.signal.aborted) return;
        setLoadedRoster({ key: requestKey, data });
        setStatus("ready");
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          onCloseRef.current();
          return;
        }
        setStatus("error");
        if (failure instanceof ControlApiError && failure.status === 400) {
          setErrorKey("policies.invalidRosterDate");
        } else {
          setErrorKey("policies.rosterDateFailed");
        }
      },
    );
  }, [access, activeRosterKey, asOfOn, dateRejected, effectiveFrom, isOpen, policyId, revision]);

  useEffect(() => {
    load();
    return () => abortRef.current?.abort();
  }, [load]);

  async function handleExport(format: "csv" | "json") {
    if (exporting || !roster) return;
    clearToasts();
    exportAbortRef.current?.abort();
    const controller = new AbortController();
    exportAbortRef.current = controller;
    setExporting(format);
    try {
      const exported = await exportPolicyRevisionRoster(
        access,
        policyId,
        revision,
        { format, asOf: roster.asOfOn, roundId: roster.roundId ?? undefined },
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      saveBlob(exported.blob, exported.filename);
      toast.done(t("policies.exported", { revision: formatInlineCount(revision), fileType: format.toUpperCase() }));
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      toast.failed(t("policies.exportFailed", { fileType: format.toUpperCase() }));
    } finally {
      if (exportAbortRef.current === controller) exportAbortRef.current = null;
      if (!controller.signal.aborted) setExporting(null);
    }
  }

  function renderRowStatus(row: PolicyRosterRow) {
    if (row.state === "overdue") {
      return <DueText date={row.dueOn} state="overdue" asOf={roster?.asOfOn} size="supporting" />;
    }
    return <LifecycleText kind="policy_acknowledgement" state={row.state} size="supporting" />;
  }

  function renderRowDetail(row: PolicyRosterRow) {
    if (row.state === "acknowledged" && row.acknowledgedAt) {
      return (
        <Text type="supporting" color="secondary">
          <Trans ns="policies-risks-checks" i18nKey="policies.acknowledgedAt" components={{ date: <DateText value={row.acknowledgedAt} withTime /> }} />
          {row.acknowledgedLanguage && ` · ${t("policies.readInLanguage", { language: policyLanguageName(row.acknowledgedLanguage) })}`}
        </Text>
      );
    }
    if (row.reason) {
      return <Text type="supporting" color="secondary">{row.reason}</Text>;
    }
    if (row.state !== "overdue" && row.dueOn) {
      return (
        <Text type="supporting" color="secondary">
          <Trans ns="policies-risks-checks" i18nKey="policies.dueOn" components={{ date: <DateText value={row.dueOn} /> }} />
        </Text>
      );
    }
    return undefined;
  }

  const sourceLabel = (row: PolicyRosterRow) =>
    row.sourceKind === "group" && row.sourceGroupName
      ? t("policies.groupName", { name: row.sourceGroupName })
      : t("policies.direct");

  const columns: TableColumn<PolicyRosterRow>[] = [
    {
      key: "person",
      header: t("policies.person"),
      width: proportional(1.3, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines
          lead={
            <Person
              person={{ id: row.memberId ?? row.personId, displayName: row.displayName }}
              inline
            />
          }
          supporting={
            <InlineFacts
              items={[
                row.email ?? undefined,
                sourceLabel(row),
              ]}
            />
          }
        />
      ),
    },
    {
      key: "status",
      header: t("policies.statusAsOfDate"),
      width: proportional(1.2, { minWidth: 0 }),
      renderCell: (row) => (
        <ItemLines
          lead={renderRowStatus(row)}
          supporting={renderRowDetail(row)}
        />
      ),
    },
  ];

  const narrowColumns: TableColumn<PolicyRosterRow>[] = [
    {
      key: "recipient",
      header: t("policies.recipient"),
      width: proportional(1),
      renderCell: (row) => (
        <ItemLines
          lead={
            <Person
              person={{ id: row.memberId ?? row.personId, displayName: row.displayName }}
              inline
            />
          }
          supporting={
            <InlineFacts
              items={[
                row.email ?? undefined,
                sourceLabel(row),
              ]}
            />
          }
        >
          {renderRowStatus(row)}
          {renderRowDetail(row)}
        </ItemLines>
      ),
    },
  ];

  const exportActions = roster && status === "ready" ? (
    <MoreMenu
      label={t("policies.export")}
      alignment="end"
      items={[
        { label: t("policies.exportCSV"), isDisabled: exporting !== null, onClick: () => void handleExport("csv") },
        { label: t("policies.exportJSON"), isDisabled: exporting !== null, onClick: () => void handleExport("json") },
      ]}
    />
  ) : undefined;

  return (
    <InfoDrawer
      title={t("policies.rosterTitle", { value: formatInlineCount(revision) })}
      subtitle={policyTitle}
      isOpen={isOpen}
      onClose={onClose}
      isBusy={exporting !== null}
      wholeTimes
    >
      <PeekBlock title={t("policies.rosterAsOfDate")}>
        <ContentStack>
          <DateField
            label={t("policies.asOfDateUTC")}
            labelTooltip={t("policies.rosterDateHint")}
            presentation="popover"
            min={effectiveFrom as ISODateString}
            value={asOfOn}
            onChange={(value) => {
              if (value) setAsOfOverride({ target: targetKey, date: value });
            }}
            onEntryErrorChange={(entry) => setDateRejectedState({ target: targetKey, rejected: entry !== null })}
          />

          {status === "loading" && !roster && <PeekSkeleton label={t("policies.loadingAcknowledgementRoster")} />}

          {status === "error" && (
            <PageFailure
              kind="load"
              title={errorMessage || t("policies.couldNotLoadAcknowledgementRoster")}
              onRetry={load}
            />
          )}

          {roster && status === "ready" && (
            <>
              <InlineRow role="group" aria-label={t("policies.pointInTimeRosterSummary")}>
                <InlineFacts
                  tone="body"
                  items={[
                    <Text key="acknowledged" as="span" hasTabularNumbers>
                      {t("policies.acknowledgedRatio", {
                        acknowledged: formatInlineCount(roster.counts.acknowledged),
                        assigned: formatInlineCount(roster.counts.requiredTotal),
                      })}
                    </Text>,
                    t("policies.overdueCount", { value: formatInlineCount(roster.counts.overdue) }),
                    t("policies.excludedCount", { value: formatInlineCount(roster.counts.excluded) }),
                    t("policies.notRequiredCount", { value: formatInlineCount(roster.counts.notRequired) }),
                  ]}
                />
              </InlineRow>
              <Facts
                placement="stack"
                aria-label={t("policies.rosterFingerprints")}
                items={[
                  { label: t("policies.rosterFingerprint"), value: <Identifier value={roster.rosterDigest} label={t("policies.rosterDigestLabel")} /> },
                  { label: t("policies.revisionFingerprint"), value: <Identifier value={roster.revisionDigest} label={t("policies.revisionDigestLabel")} /> },
                ]}
              />
            </>
          )}
        </ContentStack>
      </PeekBlock>

      {roster && status === "ready" && (
        <PeekBlock title={t("policies.recipientsCount", { value: formatInlineCount(roster.rows.length) })} actions={exportActions}>
          {roster.rows.length === 0 ? (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("policies.noDistribution")}
            >
              {t("policies.noRecipientsOnThisDate")}
            </EmptyState>
          ) : (
            <RegisterTable
              kind="log"
              aria-label={t("policies.pointInTimeAcknowledgementRoster")}
              data={roster.rows}
              idKey="personId"
              verticalAlign="top"
              textOverflow="wrap"
              emptyState={false}
              columns={columns}
              narrowColumns={narrowColumns}
            />
          )}
        </PeekBlock>
      )}
    </InfoDrawer>
  );
}
