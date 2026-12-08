import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { evidenceHref } from "../overview-workflow/workflowState";
import { reasonText, testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InlineRow, RegisterTable, TightStack } from "../ui/layout";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { CoverageText, type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type {
  JumpcloudAdministrator,
  JumpcloudRuleSummary,
  JumpcloudRun,
  JumpcloudTestResult,
} from "./transport";

const SHIPPED_TESTS = [
  {
    ruleId: "jumpcloud.admin-mfa",
    title: "Administrator multi-factor authentication",
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.adminMfa,
  },
  {
    ruleId: "jumpcloud.users-mfa-configured",
    title: "Active users have MFA configured",
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.usersMfa,
  },
  {
    ruleId: "jumpcloud.leavers-suspended",
    title: "People who left are suspended or removed",
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.leavers,
  },
  {
    ruleId: "jumpcloud.directory-insights-enabled",
    title: "Directory Insights is enabled",
    summaryOf: (run: JumpcloudRun) => run.receipt.assessment.directoryInsights,
  },
] as const;

const COVERAGE_KINDS: Record<JumpcloudRuleSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

type JumpcloudTestRow = {
  ruleId: string;
  title: string;
  check: JumpcloudTestResult | null;
  summary: JumpcloudRuleSummary | null;
  finishedAt: string | null;
};

function buildTestRows(run: JumpcloudRun | null): JumpcloudTestRow[] {
  const checksById = new Map((run?.checks ?? []).map((check) => [check.ruleId, check]));
  return SHIPPED_TESTS.map((test) => ({
    ruleId: test.ruleId,
    title: test.title,
    check: checksById.get(test.ruleId) ?? null,
    summary: run ? test.summaryOf(run) : null,
    finishedAt: run?.finishedAt ?? null,
  }));
}

export function JumpcloudTestsTable({ run, running }: { run: JumpcloudRun | null; running: boolean }) {
  const rows = buildTestRows(run);

  const resultCell = (row: JumpcloudTestRow) => {
    const outcome = (row.check?.outcome ?? row.summary?.outcome ?? "not_run") as CheckResult;
    if (!row.summary) return <CheckResultBadge result={outcome} />;
    return (
      <TightStack>
        <CheckResultBadge result={outcome} />
        <CoverageText
          coverage={COVERAGE_KINDS[row.summary.coverage]}
          detail={row.summary.coverageReasons.length > 0 ? reasonText(row.summary.coverageReasons) : undefined}
        />
      </TightStack>
    );
  };

  const checkedTime = (row: JumpcloudTestRow) => (
    row.finishedAt
      ? <DateText value={row.finishedAt} withTime />
      : running
        ? <LifecycleText kind="connector_run" state="running" />
        : null
  );

  const checkedCell = (row: JumpcloudTestRow) => (
    row.check && row.finishedAt ? (
      <TightStack>
        <DateText value={row.finishedAt} withTime />
        <Link href={evidenceHref(row.check.checkId)} hasUnderline>Open check</Link>
      </TightStack>
    ) : checkedTime(row) ?? <Text color="secondary">Not run yet</Text>
  );

  const narrowColumns: TableColumn<JumpcloudTestRow>[] = [{
    key: "test",
    header: "Test",
    width: proportional(1),
    renderCell: (row) => {
      const time = checkedTime(row);
      const description = row.check?.description ?? row.summary?.description;
      return (
        <TightStack>
          <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
          {description && <Text type="supporting" color="secondary">{description}</Text>}
          {time && <Text type="supporting" color="secondary">{time}</Text>}
          <InlineRow>
            {resultCell(row)}
            {row.check && <Link href={evidenceHref(row.check.checkId)} hasUnderline>Open check</Link>}
          </InlineRow>
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<JumpcloudTestRow>[] = [
    {
      key: "test",
      header: "Test",
      width: proportional(2.2, { minWidth: 0 }),
      renderCell: (row) => {
        const description = row.check?.description ?? row.summary?.description;
        return (
          <TightStack>
            <Link href={testHref(row.ruleId)} hasUnderline>{row.title}</Link>
            {description && <Text type="supporting" color="secondary">{description}</Text>}
          </TightStack>
        );
      },
    },
    { key: "result", header: "Result", width: pixel(CHECK_RESULT_COLUMN_WIDTH), renderCell: resultCell },
    { key: "checked", header: "Checked", width: proportional(1.1, { minWidth: 0 }), renderCell: checkedCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="JumpCloud tests"
      data={rows}
      idKey="ruleId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function adminName(admin: JumpcloudAdministrator): string {
  return admin.email ?? admin.id;
}

function AdminMfaCell({ admin }: { admin: JumpcloudAdministrator }) {
  if (admin.suspended) return <Text type="supporting" color="secondary">Not counted</Text>;
  if (admin.enableMultiFactor === true) return <LifecycleText kind="two_step_enrollment" state="enrolled" />;
  if (admin.enableMultiFactor === false) return <LifecycleText kind="two_step_enrollment" state="not_enrolled" />;
  return <Text type="supporting" color="secondary">Not reported</Text>;
}

function AdminStatusCell({ admin }: { admin: JumpcloudAdministrator }) {
  return admin.suspended
    ? <LifecycleText kind="okta_standing" state="suspended" />
    : <LifecycleText kind="member" state="active" />;
}

export function JumpcloudAdministratorsTable({ administrators }: { administrators: readonly JumpcloudAdministrator[] }) {
  const identity = (admin: JumpcloudAdministrator) => (
    <TightStack>
      <Text weight="semibold">{adminName(admin)}</Text>
      {admin.roleName && <Text type="supporting" color="secondary">{admin.roleName}</Text>}
    </TightStack>
  );

  const narrowColumns: TableColumn<JumpcloudAdministrator>[] = [{
    key: "id",
    header: "Administrator",
    width: proportional(1),
    renderCell: (admin) => (
      <TightStack>
        {identity(admin)}
        <InlineRow>
          <AdminStatusCell admin={admin} />
          <AdminMfaCell admin={admin} />
        </InlineRow>
      </TightStack>
    ),
  }];

  const columns: TableColumn<JumpcloudAdministrator>[] = [
    { key: "id", header: "Administrator", width: proportional(1.8, { minWidth: 0 }), renderCell: identity },
    { key: "status", header: "Status", width: proportional(1, { minWidth: 0 }), renderCell: (admin) => <AdminStatusCell admin={admin} /> },
    { key: "mfa", header: "MFA", width: proportional(1.1, { minWidth: 0 }), renderCell: (admin) => <AdminMfaCell admin={admin} /> },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="JumpCloud administrators"
      data={administrators}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}
