import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useId } from "react";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import GoogleAccountName from "./GoogleAccountName";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { StatusMark } from "../ui/status/StatusMark";
import { LifecycleText } from "../ui/status/LifecycleText";
import { DIFFERENCE_LABELS } from "./roster";
import {
  GOOGLE_DIRECTORY_EXPORT_FILENAME,
  isSelectedListRun,
  SOURCE_ERROR_DESCRIPTIONS,
} from "./transport";
import type {
  GoogleAdminCoverageReason,
  GoogleDirectoryObservation,
  GoogleExportErrorKind,
  GoogleExportState,
  GoogleTwoStepPart,
  NarrowedGoogleAdminReceipt,
  NarrowedGoogleRecordedRun,
  NarrowedGoogleSelectedListRun,
} from "./types";

const EXPORT_ERRORS: Record<
  GoogleExportErrorKind,
  { status: "warning" | "error"; title: string; description: string }
> = {
  outside_scope: {
    status: "warning",
    title: "Collection not found",
    description: "This collection is not available in your workspace.",
  },
  unexportable: {
    status: "error",
    title: "This collection cannot be exported",
    description:
      "The stored record did not pass the export checks or is larger than the 64 KiB export limit.",
  },
  integrity_failed: {
    status: "error",
    title: "The download did not match its fingerprint",
    description:
      "The file was not saved because its contents did not match the fingerprint or this workspace's collection.",
  },
  request_failed: {
    status: "error",
    title: "Could not export the collection",
    description: "The file could not be downloaded. Try again.",
  },
};

function buildVerifierCommand(): string {
  return [
    "docker run --rm --network none --read-only --user \"$(id -u):$(id -g)\" \\",
    `  --mount "type=bind,source=$PWD/${GOOGLE_DIRECTORY_EXPORT_FILENAME},target=/run.json,readonly" \\`,
    "  open-compliance-verifier verify-google-directory /run.json \"$expected_sha256\"",
  ].join("\n");
}

function accountState(account: GoogleDirectoryObservation): string {
  if (account.suspended && account.archived) return "Suspended and archived";
  if (account.suspended) return "Suspended";
  if (account.archived) return "Archived";
  return "Active";
}

const COVERAGE_REASONS: Record<GoogleAdminCoverageReason, string> = {
  missing_permission: "A read-only scope was not granted or Google refused a read.",
  pagination_gap: "Not every page of role assignments could be read.",
  rate_limit: "Google limited requests, so the collection stopped.",
  source_unavailable: "Google Directory could not be reached or an account could not be read.",
  out_of_licence: "The Google Workspace edition does not allow this read.",
  unconfirmed_roster: "An administrator difference is not yet accepted or excluded.",
};

function partDetail(part: GoogleTwoStepPart): string {
  return `${part.satisfied} of ${part.total} active roster accounts`;
}

function AdminSummary({ receipt }: { receipt: NarrowedGoogleAdminReceipt }) {
  const unread = receipt.observations.length === 0;
  const coverage = receipt.coverage === "complete" ? "covered" : receipt.coverage === "partial" ? "partial" : "not_covered";
  return (
    <MetadataList columns="multi" label={{ position: "top" }}>
      <MetadataListItem label="Check result">
        <CheckResultBadge result={receipt.check.outcome} />
      </MetadataListItem>
      <MetadataListItem label="Source coverage">
        <VStack gap={1}>
          <CoverageText coverage={coverage} detail={`${receipt.observations.length} of ${receipt.rosterUserIds.length} roster accounts read`} />
          {receipt.coverageReasons.map((reason) => (
            <Text key={reason} as="p" type="supporting" color="secondary">
              {COVERAGE_REASONS[reason]}
            </Text>
          ))}
        </VStack>
      </MetadataListItem>
      <MetadataListItem label="Roster">
        <Text as="span" hasTabularNumbers>
          {receipt.rosterUserIds.length} {receipt.rosterUserIds.length === 1 ? "account" : "accounts"}
        </Text>
      </MetadataListItem>
      <MetadataListItem label="Enrolled in 2-Step Verification">
        {unread ? (
          <StatusMark form="plain" label="Not read" />
        ) : (
          <LifecycleText
            kind="two_step_enrollment"
            state={receipt.enrollment.total > 0 && receipt.enrollment.satisfied === receipt.enrollment.total ? "enrolled" : "not_enrolled"}
            detail={partDetail(receipt.enrollment)}
          />
        )}
      </MetadataListItem>
      <MetadataListItem label="2-Step Verification enforced">
        {unread ? (
          <StatusMark form="plain" label="Not read" />
        ) : (
          <LifecycleText
            kind="two_step_enforcement"
            state={receipt.enforcement.total > 0 && receipt.enforcement.satisfied === receipt.enforcement.total ? "enforced" : "not_enforced"}
            detail={partDetail(receipt.enforcement)}
          />
        )}
      </MetadataListItem>
      {(receipt.suspendedUserIds.length > 0 || receipt.archivedUserIds.length > 0) && (
        <MetadataListItem label="Not evaluated">
          <Text as="span" hasTabularNumbers>
            {receipt.suspendedUserIds.length} suspended · {receipt.archivedUserIds.length} archived
          </Text>
        </MetadataListItem>
      )}
      <MetadataListItem label="Google customer">
        <Identifier value={receipt.customerId} label="Google customer ID" />
      </MetadataListItem>
    </MetadataList>
  );
}

function AdminAccounts({ receipt }: { receipt: NarrowedGoogleAdminReceipt }) {
  const headingId = useId();
  const differences = new Map(receipt.differences.map((difference) => [difference.userId, difference.kind]));
  if (receipt.observations.length === 0) {
    return (
      <VStack as="section" aria-labelledby={headingId} gap={2}>
        <Heading level={3} id={headingId}>
          Roster accounts
        </Heading>
        <Banner
          status="warning"
          title="No account settings were recorded"
          description={
            receipt.sourceErrors.accounts
              ? SOURCE_ERROR_DESCRIPTIONS[receipt.sourceErrors.accounts]
              : "The roster has no accounts to read yet."
          }
        />
      </VStack>
    );
  }
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id={headingId}>
          Accounts read
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {receipt.observations.length} {receipt.observations.length === 1 ? "account" : "accounts"}
        </Text>
      </HStack>
      <VStack className="gws-table-scroll">
        <Table
          aria-labelledby={headingId}
          data={[...receipt.observations]}
          idKey="id"
          density="compact"
          columns={[
            {
              key: "id",
              header: "Administrator",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (account) => {
                const difference = differences.get(account.id);
                return (
                  <GoogleAccountName
                    userId={account.id}
                    email={account.primaryEmail ?? null}
                    name={account.name?.fullName ?? null}
                    supporting={(
                      <Text as="span" type="supporting" color="secondary">
                        {accountState(account)}
                        {difference ? ` · ${DIFFERENCE_LABELS[difference]}` : ""}
                      </Text>
                    )}
                  />
                );
              },
            },
            {
              key: "twoStep",
              header: "2-Step Verification",
              width: proportional(1, { minWidth: 140 }),
              renderCell: (account) => (
                <VStack gap={0.5}>
                  <LifecycleText kind="two_step_enrollment" state={account.isEnrolledIn2Sv ? "enrolled" : "not_enrolled"} />
                  <LifecycleText kind="two_step_enforcement" state={account.isEnforcedIn2Sv ? "enforced" : "not_enforced"} />
                </VStack>
              ),
            },
          ]}
        />
      </VStack>
    </VStack>
  );
}

function SourceCoverage({ run }: { run: NarrowedGoogleSelectedListRun }) {
  const { receipt } = run;
  const selected = receipt.selectedUserIds.length;
  const read = receipt.observations.length;
  const coverage = receipt.coverage === "complete" ? "covered" : read > 0 ? "partial" : "not_covered";
  return (
    <VStack gap={1}>
      <CoverageText coverage={coverage} detail={`${read} of ${selected} accounts read`} />
      {receipt.coverage === "incomplete" && (
        <Text as="p" type="supporting" color="secondary">
          {SOURCE_ERROR_DESCRIPTIONS[receipt.sourceError]}
        </Text>
      )}
    </VStack>
  );
}

function AccountObservationsSection({ run }: { run: NarrowedGoogleSelectedListRun }) {
  const headingId = useId();
  const { receipt } = run;

  if (receipt.coverage === "incomplete") {
    return (
      <VStack as="section" aria-labelledby={headingId} gap={2}>
        <Heading level={3} id={headingId}>
          Selected accounts
        </Heading>
        <Banner
          status="warning"
          title="No account settings were recorded"
          description="The collection stopped before every selected account was read, so none of its readings were kept."
        />
      </VStack>
    );
  }

  const observations: GoogleDirectoryObservation[] = [...receipt.observations];

  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id={headingId}>
          Selected accounts
        </Heading>
        <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
          {observations.length} {observations.length === 1 ? "account" : "accounts"}
        </Text>
      </HStack>
      <VStack className="gws-table-scroll">
        <Table
          aria-labelledby={headingId}
          data={observations}
          idKey="id"
          density="compact"
          columns={[
            {
              key: "id",
              header: "Google user",
              width: proportional(1, { minWidth: 160 }),
              renderCell: (account) => (
                <VStack gap={0.5}>
                  <Identifier value={account.id} label="Google user ID" />
                  <Text as="span" type="supporting" color="secondary">
                    {account.isAdmin ? "Super-admin" : "Not a super-admin"} · {accountState(account)}
                  </Text>
                </VStack>
              ),
            },
            {
              key: "twoStep",
              header: "2-Step Verification",
              width: proportional(1, { minWidth: 140 }),
              renderCell: (account) => (
                <VStack gap={0.5}>
                  <LifecycleText kind="two_step_enrollment" state={account.isEnrolledIn2Sv ? "enrolled" : "not_enrolled"} />
                  <LifecycleText kind="two_step_enforcement" state={account.isEnforcedIn2Sv ? "enforced" : "not_enforced"} />
                </VStack>
              ),
            },
          ]}
        />
      </VStack>
    </VStack>
  );
}

export default function GoogleDirectoryRunSection({
  latest,
  exportState,
  onExport,
}: {
  latest: NarrowedGoogleRecordedRun | null;
  exportState: GoogleExportState;
  onExport: (run: NarrowedGoogleSelectedListRun) => void;
}) {
  const headingId = useId();

  if (!latest) {
    return (
      <VStack
        as="section"
        aria-labelledby={headingId}
        gap={3}
        className="gws-surface gws-surface-padded"
      >
        <Heading level={2} id={headingId}>
          Latest collection
        </Heading>
        <EmptyState
          title="No collection yet"
          description="Start a collection to record the 2-Step Verification settings of the administrator roster and the check result."
          headingLevel={3}
          isCompact
        />
      </VStack>
    );
  }

  if (!isSelectedListRun(latest)) {
    return (
      <VStack
        as="section"
        aria-labelledby={headingId}
        gap={4}
        className="gws-surface gws-surface-padded"
      >
        <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
          <VStack gap={0.5}>
            <Heading level={2} id={headingId}>
              Latest collection
            </Heading>
            <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
              Collection {latest.id} · <DateText value={latest.recordedAt} withTime />
            </Text>
          </VStack>
          {latest.checkId && (
            <Button label="Open check" variant="secondary" href={evidenceHref(latest.checkId)} />
          )}
        </HStack>
        <AdminSummary receipt={latest.receipt} />
        <Divider />
        <AdminAccounts receipt={latest.receipt} />
        <Text as="p" type="supporting" color="secondary">
          The check page exports this collection as a portable record that can be checked offline.
        </Text>
      </VStack>
    );
  }

  const { receipt } = latest;
  const isExporting = exportState.kind === "exporting" && exportState.runId === latest.id;
  const verifiedExport =
    exportState.kind === "verified" && exportState.runId === latest.id ? exportState : undefined;
  const exportError =
    exportState.kind === "error" && exportState.runId === latest.id
      ? EXPORT_ERRORS[exportState.errorKind]
      : undefined;

  return (
    <VStack
      as="section"
      aria-labelledby={headingId}
      gap={4}
      className="gws-surface gws-surface-padded"
    >
      <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
        <VStack gap={0.5}>
          <Heading level={2} id={headingId}>
            Latest collection
          </Heading>
          <Text as="p" type="supporting" color="secondary" hasTabularNumbers>
            Collection {latest.id} · <DateText value={latest.recordedAt} withTime />
          </Text>
        </VStack>
        <Button
          label="Export collection"
          variant="secondary"
          isLoading={isExporting}
          isDisabled={isExporting}
          onClick={() => onExport(latest)}
        />
      </HStack>

      {exportError && (
        <Banner
          status={exportError.status}
          role="alert"
          title={exportError.title}
          description={exportError.description}
        />
      )}

      {verifiedExport && (
        <VStack gap={3} className="gws-verified-pin">
          <MetadataList label={{ position: "top" }}>
            <MetadataListItem label="Fingerprint check">
              <LifecycleText kind="download" state="matched" detail={verifiedExport.filename} />
            </MetadataListItem>
            <MetadataListItem label="File fingerprint">
              <Identifier value={verifiedExport.sha256} label="file fingerprint" />
            </MetadataListItem>
          </MetadataList>
          <Text as="p" type="supporting" color="secondary">
            To check the file offline, set expected_sha256 to the fingerprint and run:
          </Text>
          <CodeBlock
            title="Check the file offline"
            language="sh"
            width="100%"
            isWrapped
            code={buildVerifierCommand()}
          />
        </VStack>
      )}

      <MetadataList columns="multi" label={{ position: "top" }}>
        <MetadataListItem label="Check result">
          <CheckResultBadge result={receipt.check.outcome} />
        </MetadataListItem>
        <MetadataListItem label="Source coverage">
          <SourceCoverage run={latest} />
        </MetadataListItem>
        <MetadataListItem label="Google customer">
          <Identifier value={receipt.customerId} label="Google customer ID" />
        </MetadataListItem>
      </MetadataList>

      <Divider />

      <AccountObservationsSection run={latest} />

      <Text as="p" type="supporting" color="secondary">
        The export holds the customer and account IDs. Keep it in private evidence storage.
      </Text>
    </VStack>
  );
}
