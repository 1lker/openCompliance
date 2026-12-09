import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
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
import { Actions, ContentStack, Facts, InlineFacts, ItemLines, RegisterTable } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  exportPolicyRevisionRoster,
  readPolicyRevisionRoster,
  triggerBlobDownload,
  type PolicyRosterResponse,
  type PolicyRosterRow,
} from "./transport";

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
  const toast = useActionToast();
  const targetKey = `${policyId}:${revision}:${effectiveFrom}:${initialAsOf ?? ""}`;
  const [asOfOverride, setAsOfOverride] = useState<{ target: string; date: ISODateString } | null>(null);
  const [dateRejectedState, setDateRejectedState] = useState<{ target: string; rejected: boolean } | null>(null);
  const [loadedRoster, setLoadedRoster] = useState<{ key: string; data: PolicyRosterResponse } | null>(null);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const [errorMessage, setErrorMessage] = useState("");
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
      setErrorMessage("Choose a date on or after this version's effective date.");
      return;
    }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setStatus("loading");
    setErrorMessage("");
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
          setErrorMessage("Choose a valid date on or after this version's effective date.");
        } else {
          setErrorMessage("Could not load the acknowledgement roster for this date.");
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
      triggerBlobDownload(exported.blob, exported.filename);
      toast.done(`Exported revision ${revision} roster as ${format.toUpperCase()}.`);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      toast.failed(`Could not export roster as ${format.toUpperCase()}.`);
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
          Acknowledged <DateText value={row.acknowledgedAt} withTime />
        </Text>
      );
    }
    if (row.reason) {
      return <Text type="supporting" color="secondary">{row.reason}</Text>;
    }
    if (row.state !== "overdue" && row.dueOn) {
      return (
        <Text type="supporting" color="secondary">
          Due <DateText value={row.dueOn} />
        </Text>
      );
    }
    return undefined;
  }

  const sourceLabel = (row: PolicyRosterRow) =>
    row.sourceKind === "group" && row.sourceGroupName
      ? `Group: ${row.sourceGroupName}`
      : "Direct";

  const columns: TableColumn<PolicyRosterRow>[] = [
    {
      key: "person",
      header: "Person",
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
      header: "Status as of date",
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
      header: "Recipient",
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
    <Actions stretchBelow="narrow">
      <Button
        label="Export CSV"
        variant="secondary"
        isLoading={exporting === "csv"}
        isDisabled={exporting !== null}
        onClick={() => void handleExport("csv")}
      />
      <Button
        label="Export JSON"
        variant="secondary"
        isLoading={exporting === "json"}
        isDisabled={exporting !== null}
        onClick={() => void handleExport("json")}
      />
    </Actions>
  ) : undefined;

  return (
    <InfoDrawer
      title={`Acknowledgement roster · Revision ${revision}`}
      subtitle={policyTitle}
      isOpen={isOpen}
      onClose={onClose}
      isBusy={exporting !== null}
      wholeTimes
    >
      <PeekBlock title="Roster as of date">
        <ContentStack>
          <DateField
            label="As of date (UTC)"
            description="Shows only people in the audience by this date and acknowledgements recorded on or before it."
            presentation="popover"
            min={effectiveFrom as ISODateString}
            value={asOfOn}
            onChange={(value) => {
              if (value) setAsOfOverride({ target: targetKey, date: value });
            }}
            onEntryErrorChange={(entry) => setDateRejectedState({ target: targetKey, rejected: entry !== null })}
          />

          {status === "loading" && !roster && <PeekSkeleton label="Loading acknowledgement roster" />}

          {status === "error" && (
            <Banner
              status="error"
              role="alert"
              title={errorMessage || "Could not load acknowledgement roster."}
              endContent={<Button label="Retry" variant="secondary" onClick={load} />}
            />
          )}

          {roster && status === "ready" && (
            <Facts
              placement="stack"
              aria-label="Point-in-time roster summary"
              items={[
                {
                  label: "Acknowledged",
                  value: (
                    <Text as="span" hasTabularNumbers>
                      {roster.counts.acknowledged} of {roster.counts.requiredTotal}
                    </Text>
                  ),
                },
                {
                  label: "Overdue",
                  value: (
                    <Text as="span" hasTabularNumbers>
                      {roster.counts.overdue}
                    </Text>
                  ),
                },
                {
                  label: "Excluded / Not required",
                  value: (
                    <Text as="span" hasTabularNumbers>
                      {roster.counts.excluded} excluded · {roster.counts.notRequired} not required
                    </Text>
                  ),
                },
                {
                  label: "Roster fingerprint",
                  value: <Identifier value={roster.rosterDigest} label="roster fingerprint" />,
                },
                {
                  label: "Revision fingerprint",
                  value: <Identifier value={roster.revisionDigest} label="policy revision fingerprint" />,
                },
              ]}
            />
          )}
        </ContentStack>
      </PeekBlock>

      {roster && status === "ready" && (
        <PeekBlock title={`Recipients (${roster.rows.length})`} actions={exportActions}>
          {roster.rows.length === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No recipients on this date"
              description="No distribution round or legacy assignment was recorded for this version on or before the selected date."
            />
          ) : (
            <RegisterTable
              kind="log"
              aria-label="Point-in-time acknowledgement roster"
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
