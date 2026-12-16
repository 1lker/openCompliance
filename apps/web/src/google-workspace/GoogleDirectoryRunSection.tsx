import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineRow, Region, RegisterTable, TightStack, TruncatedMachineValue } from "../ui/layout";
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
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

const ADMIN_2SV_RULE_ID = "google-workspace.selected-super-admin-2sv";
const admin2SvTitleText = () => connectorText("providers.googleWorkspace.superAdmin2StepVerification");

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
    get title() { return connectorText("providers.googleWorkspace.collectionNotFound"); },
    get description() { return connectorText("providers.googleWorkspace.thisCollectionIsNotAvailableInYourWorkspace"); },
  },
  unexportable: {
    status: "error",
    get title() { return connectorText("providers.googleWorkspace.thisCollectionCannotBeExported"); },
    get description() { return connectorText("providers.googleWorkspace.theStoredRecordDidNotPassTheExport"); },
  },
  integrity_failed: {
    status: "error",
    get title() { return connectorText("providers.googleWorkspace.theDownloadDidNotMatchItsFingerprint"); },
    get description() { return connectorText("providers.googleWorkspace.theFileWasNotSavedBecauseItsContents"); },
  },
  request_failed: {
    status: "error",
    get title() { return connectorText("providers.googleWorkspace.couldNotExportTheCollection"); },
    get description() { return connectorText("providers.googleWorkspace.theFileCouldNotBeDownloadedTryAgain"); },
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
  if (account.suspended && account.archived) return connectorText("providers.googleWorkspace.suspendedAndArchived");
  if (account.suspended) return connectorText("providers.googleWorkspace.suspended");
  if (account.archived) return connectorText("providers.googleWorkspace.archived");
  return connectorText("providers.common.active4");
}

const COVERAGE_REASONS: Record<GoogleAdminCoverageReason, string> = {
  get missing_permission() { return connectorText("providers.googleWorkspace.aReadOnlyScopeWasNotGrantedOr"); },
  get pagination_gap() { return connectorText("providers.googleWorkspace.notEveryPageOfRoleAssignmentsCouldBe"); },
  get rate_limit() { return connectorText("providers.googleWorkspace.googleLimitedRequestsSoTheCollectionStopped"); },
  get source_unavailable() { return connectorText("providers.googleWorkspace.googleDirectoryCouldNotBeReachedOrAn"); },
  get out_of_licence() { return connectorText("providers.googleWorkspace.theGoogleWorkspaceEditionDoesNotAllowThis"); },
  get unconfirmed_roster() { return connectorText("providers.googleWorkspace.anAdministratorDifferenceIsNotYetAcceptedOr"); },
  get setting_not_set() { return connectorText("providers.googleWorkspace.aRequiredTestSettingIsNotSet"); },
  get overlapping_settings() { return connectorText("providers.googleWorkspace.configuredTestSettingsOverlap"); },
};

function partDetail(part: GoogleTwoStepPart): string {
  return connectorText("providers.googleWorkspace.ofActiveRosterAccounts", { v0: part.satisfied, v1: part.total });
}

function TestsTable({ latest }: { latest: NarrowedGoogleRecordedRun | null }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const row: TestRow = {
    ruleId: ADMIN_2SV_RULE_ID,
    title: admin2SvTitleText(),
    outcome: (latest?.receipt.check.outcome ?? "not_run") as CheckResult,
    checkedAt: latest?.recordedAt ?? null,
    checkId: latest?.checkId ?? null,
  };
  const narrowColumns: TableColumn<TestRow>[] = [{
    key: "test",
    header: tProvider("providers.common.test"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <TextLink href={testHref(item.ruleId)}>{item.title}</TextLink>
        <InlineRow>
          <CheckResultBadge result={item.outcome} />
          {item.checkedAt && <Text type="supporting" color="secondary"><DateText value={item.checkedAt} withTime /></Text>}
          {item.checkId && <ActionLink href={evidenceHref(item.checkId)} label={tProvider("providers.common.openCheck2")} />}
        </InlineRow>
      </TightStack>
    ),
  }];
  const columns: TableColumn<TestRow>[] = [
    {
      key: "test",
      header: tProvider("providers.common.test"),
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (item) => <TextLink href={testHref(item.ruleId)}>{item.title}</TextLink>,
    },
    {
      key: "result",
      header: tProvider("providers.common.result"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (item) => <CheckResultBadge result={item.outcome} />,
    },
    {
      key: "checked",
      header: tProvider("providers.common.checked"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (item) => (
        item.checkedAt ? (
          <TightStack>
            <DateText value={item.checkedAt} withTime />
            {item.checkId && <ActionLink isFlush href={evidenceHref(item.checkId)} label={tProvider("providers.common.openCheck2")} />}
          </TightStack>
        ) : (
          <Text color="secondary">{tProvider("providers.common.notRunYet")}</Text>
        )
      ),
    },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.googleWorkspace.googleWorkspaceTests")}
      data={[row]}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AdminSummary({ receipt }: { receipt: NarrowedGoogleAdminReceipt }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const unread = receipt.observations.length === 0;
  const coverage = receipt.coverage === "complete" ? "covered" : receipt.coverage === "partial" ? "partial" : "not_covered";
  return (
    <Facts placement="page">
      <MetadataListItem label={tProvider("providers.googleWorkspace.sourceCoverage")}>
        <TightStack>
          <CoverageText coverage={coverage} detail={tProvider("providers.googleWorkspace.ofRosterAccountsRead", { v0: receipt.observations.length, v1: receipt.rosterUserIds.length })} />
          {receipt.coverageReasons.map((reason) => (
            <Text key={reason} as="p" color="secondary">
              {COVERAGE_REASONS[reason]}
            </Text>
          ))}
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label={tProvider("providers.googleWorkspace.enrolledIn2StepVerification")}>
        {unread ? (
          <Text color="secondary">{tProvider("providers.common.notRead2")}</Text>
        ) : (
          <LifecycleText
            kind="two_step_enrollment"
            state={receipt.enrollment.total > 0 && receipt.enrollment.satisfied === receipt.enrollment.total ? "enrolled" : "not_enrolled"}
            detail={partDetail(receipt.enrollment)}
          />
        )}
      </MetadataListItem>
      <MetadataListItem label={tProvider("providers.googleWorkspace.value2StepVerificationEnforced")}>
        {unread ? (
          <Text color="secondary">{tProvider("providers.common.notRead2")}</Text>
        ) : (
          <LifecycleText
            kind="two_step_enforcement"
            state={receipt.enforcement.total > 0 && receipt.enforcement.satisfied === receipt.enforcement.total ? "enforced" : "not_enforced"}
            detail={partDetail(receipt.enforcement)}
          />
        )}
      </MetadataListItem>
      {(receipt.suspendedUserIds.length > 0 || receipt.archivedUserIds.length > 0) && (
        <MetadataListItem label={tProvider("providers.googleWorkspace.notEvaluated2")}>
          <Text as="span" hasTabularNumbers>
            {tProvider("providers.googleWorkspace.inactiveAccounts", { suspended: formatCount(receipt.suspendedUserIds.length), archived: formatCount(receipt.archivedUserIds.length) })}
          </Text>
        </MetadataListItem>
      )}
    </Facts>
  );
}

function AdminAccounts({ receipt }: { receipt: NarrowedGoogleAdminReceipt }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const differences = new Map(receipt.differences.map((difference) => [difference.userId, difference.kind]));
  if (receipt.observations.length === 0) {
    return (
      <Region level={3} title={tProvider("providers.googleWorkspace.rosterAccounts")}>
        <Text as="p" color="secondary">
          {receipt.sourceErrors.accounts
            ? SOURCE_ERROR_DESCRIPTIONS[receipt.sourceErrors.accounts]
            : tProvider("providers.googleWorkspace.theRosterHasNoAccountsToReadYet")}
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
    <TightStack>
      <LifecycleText kind="two_step_enrollment" state={account.isEnrolledIn2Sv ? "enrolled" : "not_enrolled"} />
      <LifecycleText kind="two_step_enforcement" state={account.isEnforcedIn2Sv ? "enforced" : "not_enforced"} />
    </TightStack>
  );
  const narrowColumns: TableColumn<GoogleDirectoryObservation>[] = [{
    key: "id",
    header: tProvider("providers.common.administrator"),
    width: proportional(1),
    renderCell: (account) => (
      <TightStack>
        {accountCell(account)}
        {twoStepCell(account)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<GoogleDirectoryObservation>[] = [
    { key: "id", header: tProvider("providers.common.administrator"), width: proportional(1.4, { minWidth: 0 }), renderCell: accountCell },
    { key: "twoStep", header: tProvider("providers.googleWorkspace.value2StepVerification"), width: proportional(1, { minWidth: 0 }), renderCell: twoStepCell },
  ];
  return (
    <Region
      level={3}
      title={tProvider("providers.googleWorkspace.accountsRead")}
      meta={tProvider("providers.googleWorkspace.accountsTotal", { count: receipt.observations.length, amount: formatCount(receipt.observations.length) })}
    >
      <RegisterTable
        kind="log"
        aria-label={tProvider("providers.googleWorkspace.accountsRead")}
        data={receipt.observations}
        idKey="id"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}

function SourceCoverage({ run }: { run: NarrowedGoogleSelectedListRun }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { receipt } = run;
  const selected = receipt.selectedUserIds.length;
  const read = receipt.observations.length;
  const coverage = receipt.coverage === "complete" ? "covered" : read > 0 ? "partial" : "not_covered";
  return (
    <TightStack>
      <CoverageText coverage={coverage} detail={tProvider("providers.googleWorkspace.ofAccountsRead", { v0: read, v1: selected })} />
      {receipt.coverage === "incomplete" && (
        <Text as="p" color="secondary">
          {SOURCE_ERROR_DESCRIPTIONS[receipt.sourceError]}
        </Text>
      )}
    </TightStack>
  );
}

function AccountObservationsSection({ run }: { run: NarrowedGoogleSelectedListRun }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { receipt } = run;

  if (receipt.coverage === "incomplete") {
    return (
      <Region level={3} title={tProvider("providers.common.selectedAccounts")}>
        <Text as="p" color="secondary">
          {tProvider("providers.googleWorkspace.noAccountSettingsWereRecordedTheCollectionStopped")}
        </Text>
      </Region>
    );
  }

  const observations: GoogleDirectoryObservation[] = [...receipt.observations];
  const userCell = (account: GoogleDirectoryObservation) => (
    <TightStack>
      <TruncatedMachineValue value={account.id} />
      <Text as="span" type="supporting" color="secondary">
        {account.isAdmin ? tProvider("providers.googleWorkspace.superAdmin2") : tProvider("providers.googleWorkspace.notASuperAdmin")} · {accountState(account)}
      </Text>
    </TightStack>
  );
  const twoStepCell = (account: GoogleDirectoryObservation) => (
    <TightStack>
      <LifecycleText kind="two_step_enrollment" state={account.isEnrolledIn2Sv ? "enrolled" : "not_enrolled"} />
      <LifecycleText kind="two_step_enforcement" state={account.isEnforcedIn2Sv ? "enforced" : "not_enforced"} />
    </TightStack>
  );
  const narrowColumns: TableColumn<GoogleDirectoryObservation>[] = [{
    key: "id",
    header: tProvider("providers.googleWorkspace.googleUser"),
    width: proportional(1),
    renderCell: (account) => (
      <TightStack>
        {userCell(account)}
        {twoStepCell(account)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<GoogleDirectoryObservation>[] = [
    { key: "id", header: tProvider("providers.googleWorkspace.googleUser"), width: proportional(1.4, { minWidth: 0 }), renderCell: userCell },
    { key: "twoStep", header: tProvider("providers.googleWorkspace.value2StepVerification"), width: proportional(1, { minWidth: 0 }), renderCell: twoStepCell },
  ];

  return (
    <Region
      level={3}
      title={tProvider("providers.common.selectedAccounts")}
      meta={tProvider("providers.googleWorkspace.accountsTotal", { count: observations.length, amount: formatCount(observations.length) })}
    >
      <RegisterTable
        kind="log"
        aria-label={tProvider("providers.common.selectedAccounts")}
        data={observations}
        idKey="id"
        columns={columns}
        narrowColumns={narrowColumns}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (!latest) {
    return (
      <Region title={tProvider("providers.common.tests")}>
        <TestsTable latest={null} />
      </Region>
    );
  }

  if (!isSelectedListRun(latest)) {
    return (
      <Region
        title={tProvider("providers.common.tests")}
        meta={tProvider("providers.googleWorkspace.collection", { v0: latest.id })}
      >
        <TestsTable latest={latest} />
        <AdminSummary receipt={latest.receipt} />
        <AdminAccounts receipt={latest.receipt} />
        <Text as="p" color="secondary">
          {tProvider("providers.googleWorkspace.theCheckPageExportsThisCollectionAsA")}
        </Text>
      </Region>
    );
  }

  const isExporting = exportState.kind === "exporting" && exportState.runId === latest.id;
  const verifiedExport =
    exportState.kind === "verified" && exportState.runId === latest.id ? exportState : undefined;
  const exportError =
    exportState.kind === "error" && exportState.runId === latest.id
      ? EXPORT_ERRORS[exportState.errorKind]
      : undefined;

  return (
    <Region
      title={tProvider("providers.common.tests")}
      meta={tProvider("providers.googleWorkspace.collection", { v0: latest.id })}
      actions={(
        <Button
          label={tProvider("providers.googleWorkspace.exportCollection")}
          variant="secondary"
          isLoading={isExporting}
          isDisabled={isExporting}
          onClick={() => onExport(latest)}
        />
      )}
    >
      <TestsTable latest={latest} />

      {exportError && (
        <Banner
          status={exportError.status}
          role="alert"
          title={exportError.title}
          description={exportError.description}
        />
      )}

      {verifiedExport && (
        <ContentStack>
          <Facts placement="page">
            <MetadataListItem label={tProvider("providers.googleWorkspace.fingerprintCheck")}>
              <LifecycleText kind="download" state="matched" detail={verifiedExport.filename} />
            </MetadataListItem>
            <MetadataListItem label={tProvider("providers.googleWorkspace.fileFingerprint")}>
              <Identifier value={verifiedExport.sha256} label={tProvider("providers.googleWorkspace.fileFingerprint2")} />
            </MetadataListItem>
          </Facts>
          <Text as="p" color="secondary">
            {tProvider("providers.googleWorkspace.toCheckTheFileOfflineSetExpectedSha256")}
          </Text>
          <CodeBlock
            title={tProvider("providers.googleWorkspace.checkTheFileOffline")}
            language="sh"
            isWrapped
            code={buildVerifierCommand()}
          />
        </ContentStack>
      )}

      <Facts placement="page">
        <MetadataListItem label={tProvider("providers.googleWorkspace.sourceCoverage")}>
          <SourceCoverage run={latest} />
        </MetadataListItem>
      </Facts>

      <AccountObservationsSection run={latest} />

      <Text as="p" color="secondary">
        {tProvider("providers.googleWorkspace.theExportHoldsTheCustomerAndAccountIDs")}
      </Text>
    </Region>
  );
}
