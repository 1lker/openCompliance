import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Region, RegisterTable, TightStack, TruncatedMachineValue } from "../ui/layout";
import { type CheckResult } from "../ui/status/CheckResultBadge";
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
  GoogleRosterDifferenceView,
  GoogleTwoStepPart,
  NarrowedGoogleAdminReceipt,
  NarrowedGoogleRecordedRun,
  NarrowedGoogleSelectedListRun,
} from "./types";

const ADMIN_2SV_RULE_ID = "google-workspace.selected-super-admin-2sv";
const admin2SvTitleText = () => connectorText("providers.googleWorkspace.superAdmin2StepVerification");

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

export const COVERAGE_REASONS: Record<GoogleAdminCoverageReason, string> = {
  get missing_permission() { return connectorText("providers.googleWorkspace.aReadOnlyScopeWasNotGrantedOr"); },
  get pagination_gap() { return connectorText("providers.googleWorkspace.notEveryPageOfRoleAssignmentsCouldBe"); },
  get rate_limit() { return connectorText("providers.googleWorkspace.googleLimitedRequestsSoTheCollectionStopped"); },
  get source_unavailable() { return connectorText("providers.googleWorkspace.googleDirectoryCouldNotBeReachedOrAn"); },
  get credential_refused() { return connectorText("connectors.savedCredentialRefused"); },
  get out_of_licence() { return connectorText("providers.googleWorkspace.theGoogleWorkspaceEditionDoesNotAllowThis"); },
  get unconfirmed_roster() { return connectorText("providers.googleWorkspace.anAdministratorDifferenceIsNotYetAcceptedOr"); },
  get setting_not_set() { return connectorText("providers.googleWorkspace.aRequiredTestSettingIsNotSet"); },
  get overlapping_settings() { return connectorText("providers.googleWorkspace.configuredTestSettingsOverlap"); },
  get no_people_roster() { return connectorText("connectors.noPeopleRoster"); },
  get not_stated() { return connectorText("connectors.notStated"); },
  get not_in_use() { return connectorText("connectors.notInUse"); },
  get too_early() { return connectorText("connectors.tooEarly"); },
  get contradictory() { return connectorText("connectors.contradictory"); },
};

function partDetail(part: GoogleTwoStepPart): string {
  return connectorText("providers.googleWorkspace.ofActiveRosterAccounts", { v0: part.satisfied, v1: part.total });
}

function TestsTable({ latest }: { latest: NarrowedGoogleRecordedRun | null }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <ConnectorTestsTable
      label={t("providers.googleWorkspace.googleWorkspaceTests")}
      labels={{ openCheck: t("providers.common.openCheck2") }}
      running={false}
      checkAction="always"
      rows={[{
        ruleId: ADMIN_2SV_RULE_ID,
        title: admin2SvTitleText(),
        result: (latest?.receipt.check.outcome ?? "not_run") as CheckResult,
        checkedAt: latest?.recordedAt ?? null,
        checkId: latest?.checkId ?? null,
      }]}
    />
  );
}

function AdminSummary({ receipt }: { receipt: NarrowedGoogleAdminReceipt }) {
  const { t } = useTranslation("evidence-connectors");
  const unread = receipt.observations.length === 0;
  const coverage = receipt.coverage === "complete" ? "covered" : receipt.coverage === "partial" ? "partial" : "not_covered";
  return (
    <Facts placement="page">
      <MetadataListItem label={t("providers.googleWorkspace.sourceCoverage")}>
        <TightStack>
          <CoverageText coverage={coverage} detail={t("providers.googleWorkspace.ofRosterAccountsRead", { v0: receipt.observations.length, v1: receipt.rosterUserIds.length })} />
          {receipt.coverageReasons.map((reason) => (
            <Text key={reason} as="p" color="secondary">
              {COVERAGE_REASONS[reason]}
            </Text>
          ))}
        </TightStack>
      </MetadataListItem>
      <MetadataListItem label={t("providers.googleWorkspace.enrolledIn2StepVerification")}>
        {unread ? (
          <Text color="secondary">{t("providers.common.notRead2")}</Text>
        ) : (
          <LifecycleText
            kind="two_step_enrollment"
            state={receipt.enrollment.total > 0 && receipt.enrollment.satisfied === receipt.enrollment.total ? "enrolled" : "not_enrolled"}
            detail={partDetail(receipt.enrollment)}
          />
        )}
      </MetadataListItem>
      <MetadataListItem label={t("providers.googleWorkspace.value2StepVerificationEnforced")}>
        {unread ? (
          <Text color="secondary">{t("providers.common.notRead2")}</Text>
        ) : (
          <LifecycleText
            kind="two_step_enforcement"
            state={receipt.enforcement.total > 0 && receipt.enforcement.satisfied === receipt.enforcement.total ? "enforced" : "not_enforced"}
            detail={partDetail(receipt.enforcement)}
          />
        )}
      </MetadataListItem>
      {(receipt.suspendedUserIds.length > 0 || receipt.archivedUserIds.length > 0) && (
        <MetadataListItem label={t("providers.googleWorkspace.notEvaluated2")}>
          <Text as="span" hasTabularNumbers>
            {t("providers.googleWorkspace.inactiveAccounts", { suspended: connectorCount(receipt.suspendedUserIds.length), archived: connectorCount(receipt.archivedUserIds.length) })}
          </Text>
        </MetadataListItem>
      )}
    </Facts>
  );
}

function AdminAccounts({ receipt, openDifferences }: {
  receipt: NarrowedGoogleAdminReceipt;
  openDifferences: readonly GoogleRosterDifferenceView[];
}) {
  const { t } = useTranslation("evidence-connectors");
  // Keep historical differences that are no longer in the live review queue.
  const differences = new Map(receipt.differences.map((difference) => [difference.userId, difference.kind]));
  for (const { userId, kind } of openDifferences) {
    if (differences.get(userId) === kind) differences.delete(userId);
  }
  if (receipt.observations.length === 0) {
    return (
      <Region level={3} title={t("providers.googleWorkspace.rosterAccounts")}>
        <Text as="p" color="secondary">
          {receipt.sourceErrors.accounts
            ? SOURCE_ERROR_DESCRIPTIONS[receipt.sourceErrors.accounts]
            : t("providers.googleWorkspace.theRosterHasNoAccountsToReadYet")}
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
    header: t("providers.common.administrator"),
    width: proportional(1),
    renderCell: (account) => (
      <TightStack>
        {accountCell(account)}
        {twoStepCell(account)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<GoogleDirectoryObservation>[] = [
    { key: "id", header: t("providers.common.administrator"), width: proportional(1.4, { minWidth: 0 }), renderCell: accountCell },
    { key: "twoStep", header: t("providers.googleWorkspace.value2StepVerification"), width: proportional(1, { minWidth: 0 }), renderCell: twoStepCell },
  ];
  return (
    <Region
      level={3}
      title={t("providers.googleWorkspace.accountsRead")}
      meta={t("providers.googleWorkspace.accountsTotal", { count: receipt.observations.length, amount: connectorCount(receipt.observations.length) })}
    >
      <RegisterTable
        kind="log"
        aria-label={t("providers.googleWorkspace.accountsRead")}
        data={receipt.observations}
        idKey="id"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}

function SourceCoverage({ run }: { run: NarrowedGoogleSelectedListRun }) {
  const { t } = useTranslation("evidence-connectors");
  const { receipt } = run;
  const selected = receipt.selectedUserIds.length;
  const read = receipt.observations.length;
  const coverage = receipt.coverage === "complete" ? "covered" : read > 0 ? "partial" : "not_covered";
  return (
    <TightStack>
      <CoverageText coverage={coverage} detail={t("providers.googleWorkspace.ofAccountsRead", { v0: read, v1: selected })} />
      {receipt.coverage === "incomplete" && (
        <Text as="p" color="secondary">
          {SOURCE_ERROR_DESCRIPTIONS[receipt.sourceError]}
        </Text>
      )}
    </TightStack>
  );
}

function AccountObservationsSection({ run }: { run: NarrowedGoogleSelectedListRun }) {
  const { t } = useTranslation("evidence-connectors");
  const { receipt } = run;

  if (receipt.coverage === "incomplete") {
    return (
      <Region level={3} title={t("providers.common.selectedAccounts")}>
        <Text as="p" color="secondary">
          {t("providers.googleWorkspace.noAccountSettingsWereRecordedTheCollectionStopped")}
        </Text>
      </Region>
    );
  }

  const observations: GoogleDirectoryObservation[] = [...receipt.observations];
  const userCell = (account: GoogleDirectoryObservation) => (
    <TightStack>
      <TruncatedMachineValue value={account.id} />
      <Text as="span" type="supporting" color="secondary">
        {account.isAdmin ? t("providers.googleWorkspace.superAdmin2") : t("providers.googleWorkspace.notASuperAdmin")} · {accountState(account)}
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
    header: t("providers.googleWorkspace.googleUser"),
    width: proportional(1),
    renderCell: (account) => (
      <TightStack>
        {userCell(account)}
        {twoStepCell(account)}
      </TightStack>
    ),
  }];
  const columns: TableColumn<GoogleDirectoryObservation>[] = [
    { key: "id", header: t("providers.googleWorkspace.googleUser"), width: proportional(1.4, { minWidth: 0 }), renderCell: userCell },
    { key: "twoStep", header: t("providers.googleWorkspace.value2StepVerification"), width: proportional(1, { minWidth: 0 }), renderCell: twoStepCell },
  ];

  return (
    <Region
      level={3}
      title={t("providers.common.selectedAccounts")}
      meta={t("providers.googleWorkspace.accountsTotal", { count: observations.length, amount: connectorCount(observations.length) })}
    >
      <RegisterTable
        kind="log"
        aria-label={t("providers.common.selectedAccounts")}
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
  openDifferences,
  exportState,
  onExport,
}: {
  latest: NarrowedGoogleRecordedRun | null;
  openDifferences: readonly GoogleRosterDifferenceView[];
  exportState: GoogleExportState;
  onExport: (run: NarrowedGoogleSelectedListRun) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (!latest) {
    return (
      <ConnectorTestsRegion>
        <TestsTable latest={null} />
      </ConnectorTestsRegion>
    );
  }

  if (!isSelectedListRun(latest)) {
    return (
      <ConnectorTestsRegion>
        <TestsTable latest={latest} />
        {/* What the run read: open when the run failed (which accounts failed), folded when the page notice says why it could not decide. */}
        <Collapsible
          key={latest.id}
          defaultIsOpen={latest.receipt.check.outcome === "failed"}
          trigger={<Text as="span" type="label" weight="semibold">{t("providers.googleWorkspace.runDetails")}</Text>}
        >
          <ContentStack>
            <AdminSummary receipt={latest.receipt} />
            <AdminAccounts receipt={latest.receipt} openDifferences={openDifferences} />
          </ContentStack>
        </Collapsible>
      </ConnectorTestsRegion>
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
    <ConnectorTestsRegion
      meta={t("providers.googleWorkspace.collection", { v0: latest.id })}
      actions={(
        <Button
          label={t("providers.googleWorkspace.exportCollection")}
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
            <MetadataListItem label={t("providers.googleWorkspace.fingerprintCheck")}>
              <LifecycleText kind="download" state="matched" detail={verifiedExport.filename} />
            </MetadataListItem>
            <MetadataListItem label={t("providers.googleWorkspace.fileFingerprint")}>
              <Identifier value={verifiedExport.sha256} label={t("providers.googleWorkspace.fileFingerprint2")} />
            </MetadataListItem>
          </Facts>
          <Text as="p" color="secondary">
            {t("providers.googleWorkspace.toCheckTheFileOfflineSetExpectedSha256")}
          </Text>
          <CodeBlock
            title={t("providers.googleWorkspace.checkTheFileOffline")}
            language="sh"
            isWrapped
            code={buildVerifierCommand()}
          />
        </ContentStack>
      )}

      <Facts placement="page">
        <MetadataListItem label={t("providers.googleWorkspace.sourceCoverage")}>
          <SourceCoverage run={latest} />
        </MetadataListItem>
      </Facts>

      <AccountObservationsSection run={latest} />

      <Text as="p" color="secondary">
        {t("providers.googleWorkspace.theExportHoldsTheCustomerAndAccountIDs")}
      </Text>
    </ConnectorTestsRegion>
  );
}
