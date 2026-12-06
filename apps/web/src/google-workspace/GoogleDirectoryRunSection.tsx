import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { CoverageText } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import GoogleAccountName from "./GoogleAccountName";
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

const ADMIN_2SV_RULE_ID = "google-workspace.selected-super-admin-2sv";
const ADMIN_2SV_TITLE = "Super admin 2-Step Verification";

type TestRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  checkedAt: string | null;
  checkId: string | null;
};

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

function TestsTable({ latest, narrow }: { latest: NarrowedGoogleRecordedRun | null; narrow: boolean }) {
  const row: TestRow = {
    ruleId: ADMIN_2SV_RULE_ID,
    title: ADMIN_2SV_TITLE,
    outcome: (latest?.receipt.check.outcome ?? "not_run") as CheckResult,
    checkedAt: latest?.recordedAt ?? null,
    checkId: latest?.checkId ?? null,
  };
  const columns: TableColumn<TestRow>[] = narrow
    ? [{
      key: "test",
      header: "Test",
      width: proportional(1),
      renderCell: (item) => (
        <VStack gap={1}>
          <Link href={testHref(item.ruleId)} hasUnderline>{item.title}</Link>
          <HStack gap={3} vAlign="center" wrap="wrap">
            <CheckResultBadge result={item.outcome} />
            {item.checkedAt && <Text type="supporting" color="secondary"><DateText value={item.checkedAt} withTime /></Text>}
            {item.checkId && <Link href={evidenceHref(item.checkId)} hasUnderline>Open check</Link>}
          </HStack>
        </VStack>
      ),
    }]
    : [
      {
        key: "test",
        header: "Test",
        width: proportional(2.2, { minWidth: 0 }),
        renderCell: (item) => <Link href={testHref(item.ruleId)} hasUnderline>{item.title}</Link>,
      },
      {
        key: "result",
        header: "Result",
        width: pixel(CHECK_RESULT_COLUMN_WIDTH),
        renderCell: (item) => <CheckResultBadge result={item.outcome} />,
      },
      {
        key: "checked",
        header: "Checked",
        width: proportional(1, { minWidth: 0 }),
        renderCell: (item) => (
          item.checkedAt ? (
            <VStack gap={0.5}>
              <DateText value={item.checkedAt} withTime />
              {item.checkId && <Link href={evidenceHref(item.checkId)} hasUnderline>Open check</Link>}
            </VStack>
          ) : (
            <Text color="secondary">Not run yet</Text>
          )
        ),
      },
    ];
  return (
    <Table
      aria-label="Google Workspace tests"
      data={[row]}
      idKey="ruleId"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
      columns={columns}
    />
  );
}

function AdminSummary({ receipt }: { receipt: NarrowedGoogleAdminReceipt }) {
  const unread = receipt.observations.length === 0;
  const coverage = receipt.coverage === "complete" ? "covered" : receipt.coverage === "partial" ? "partial" : "not_covered";
  return (
    <Panel>
      <MetadataList columns="multi" label={{ position: "top" }}>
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
            <Text color="secondary">Not read</Text>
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
            <Text color="secondary">Not read</Text>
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
      </MetadataList>
    </Panel>
  );
}

function AdminAccounts({ receipt, narrow }: { receipt: NarrowedGoogleAdminReceipt; narrow: boolean }) {
  const differences = new Map(receipt.differences.map((difference) => [difference.userId, difference.kind]));
  if (receipt.observations.length === 0) {
    return (
      <Region level={3} title="Roster accounts">
        <Text as="p" color="secondary">
          {receipt.sourceErrors.accounts
            ? SOURCE_ERROR_DESCRIPTIONS[receipt.sourceErrors.accounts]
            : "The roster has no accounts to read yet."}
        </Text>
      </Region>
    );
  }
  const accountCell = (account: GoogleDirectoryObservation) => {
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
  };
  const twoStepCell = (account: GoogleDirectoryObservation) => (
    <VStack gap={0.5}>
      <LifecycleText kind="two_step_enrollment" state={account.isEnrolledIn2Sv ? "enrolled" : "not_enrolled"} />
      <LifecycleText kind="two_step_enforcement" state={account.isEnforcedIn2Sv ? "enforced" : "not_enforced"} />
    </VStack>
  );
  const columns: TableColumn<GoogleDirectoryObservation>[] = narrow
    ? [{
      key: "id",
      header: "Administrator",
      width: proportional(1),
      renderCell: (account) => (
        <VStack gap={1.5}>
          {accountCell(account)}
          {twoStepCell(account)}
        </VStack>
      ),
    }]
    : [
      { key: "id", header: "Administrator", width: proportional(1.4, { minWidth: 0 }), renderCell: accountCell },
      { key: "twoStep", header: "2-Step Verification", width: proportional(1, { minWidth: 0 }), renderCell: twoStepCell },
    ];
  return (
    <Region
      level={3}
      title="Accounts read"
      meta={`${receipt.observations.length} ${receipt.observations.length === 1 ? "account" : "accounts"}`}
    >
      <Table
        aria-label="Accounts read"
        data={[...receipt.observations]}
        idKey="id"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="middle"
        columns={columns}
      />
    </Region>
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

function AccountObservationsSection({ run, narrow }: { run: NarrowedGoogleSelectedListRun; narrow: boolean }) {
  const { receipt } = run;

  if (receipt.coverage === "incomplete") {
    return (
      <Region level={3} title="Selected accounts">
        <Text as="p" color="secondary">
          No account settings were recorded. The collection stopped before every selected account was read, so none of its readings were kept.
        </Text>
      </Region>
    );
  }

  const observations: GoogleDirectoryObservation[] = [...receipt.observations];
  const userCell = (account: GoogleDirectoryObservation) => (
    <VStack gap={0.5}>
      <Identifier value={account.id} label="Google user ID" />
      <Text as="span" type="supporting" color="secondary">
        {account.isAdmin ? "Super-admin" : "Not a super-admin"} · {accountState(account)}
      </Text>
    </VStack>
  );
  const twoStepCell = (account: GoogleDirectoryObservation) => (
    <VStack gap={0.5}>
      <LifecycleText kind="two_step_enrollment" state={account.isEnrolledIn2Sv ? "enrolled" : "not_enrolled"} />
      <LifecycleText kind="two_step_enforcement" state={account.isEnforcedIn2Sv ? "enforced" : "not_enforced"} />
    </VStack>
  );
  const columns: TableColumn<GoogleDirectoryObservation>[] = narrow
    ? [{
      key: "id",
      header: "Google user",
      width: proportional(1),
      renderCell: (account) => (
        <VStack gap={1.5}>
          {userCell(account)}
          {twoStepCell(account)}
        </VStack>
      ),
    }]
    : [
      { key: "id", header: "Google user", width: proportional(1.4, { minWidth: 0 }), renderCell: userCell },
      { key: "twoStep", header: "2-Step Verification", width: proportional(1, { minWidth: 0 }), renderCell: twoStepCell },
    ];

  return (
    <Region
      level={3}
      title="Selected accounts"
      meta={`${observations.length} ${observations.length === 1 ? "account" : "accounts"}`}
    >
      <Table
        aria-label="Selected accounts"
        data={observations}
        idKey="id"
        density="compact"
        dividers="rows"
        hasHover
        verticalAlign="middle"
        columns={columns}
      />
    </Region>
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
  const narrow = useIsNarrow();

  if (!latest) {
    return (
      <Region title="Tests">
        <VStack gap={4}>
          <TestsTable latest={null} narrow={narrow} />
          <EmptyState
            title="No collection yet"
            description="Connect Google Workspace to record the 2-Step Verification settings of the administrator roster and the check result."
            headingLevel={3}
            isCompact
          />
        </VStack>
      </Region>
    );
  }

  if (!isSelectedListRun(latest)) {
    return (
      <Region
        title="Tests"
        meta={<>Collection {latest.id} · <DateText value={latest.recordedAt} withTime /></>}
      >
        <VStack gap={4}>
          <TestsTable latest={latest} narrow={narrow} />
          <AdminSummary receipt={latest.receipt} />
          <AdminAccounts receipt={latest.receipt} narrow={narrow} />
          <Text as="p" type="supporting" color="secondary">
            The check page exports this collection as a portable record that can be checked offline.
          </Text>
        </VStack>
      </Region>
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
    <ActionRegion
      title="Tests"
      meta={<>Collection {latest.id} · <DateText value={latest.recordedAt} withTime /></>}
      actions={(
        <Button
          label="Export collection"
          variant="secondary"
          isLoading={isExporting}
          isDisabled={isExporting}
          onClick={() => onExport(latest)}
        />
      )}
    >
      <VStack gap={4}>
        <TestsTable latest={latest} narrow={narrow} />

        {exportError && (
          <Banner
            status={exportError.status}
            role="alert"
            title={exportError.title}
            description={exportError.description}
          />
        )}

        {verifiedExport && (
          <Panel>
            <VStack gap={3}>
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
          </Panel>
        )}

        <Panel>
          <MetadataList columns="multi" label={{ position: "top" }}>
            <MetadataListItem label="Source coverage">
              <SourceCoverage run={latest} />
            </MetadataListItem>
          </MetadataList>
        </Panel>

        <AccountObservationsSection run={latest} narrow={narrow} />

        <Text as="p" type="supporting" color="secondary">
          The export holds the customer and account IDs. Keep it in private evidence storage.
        </Text>
      </VStack>
    </ActionRegion>
  );
}
