import { useTranslation } from "react-i18next";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { providerDisplay } from "../connectors/providerDisplay";
import type { components } from "../generated/schema";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/workspaceAdmin";
import { InlineFacts, Region, RegisterTable, TightStack } from "../ui/layout";
import { tokenFailures } from "./accounts";
import type { ConnectorScreenDefinition } from "./definition";
import { Quiet } from "./parts";

type Connection = components["schemas"]["HetznerConnection"];
type Run = NonNullable<Connection["latestRun"]>;
type Project = components["schemas"]["HetznerProject"];
type ProjectRead = NonNullable<Project["read"]>;
type SourceError = NonNullable<ProjectRead["error"]>;

/** A connected project as a table row. Names may repeat, so the row is told apart by its place in the connection. */
type ProjectRow = Project & { id: string };

/** The read errors someone can act on by themselves; any other one reads as a project not read in full. */
const NAMED_ERRORS = ["secret_unreadable", "authentication", "permission_denied", "duplicate_project"] as const satisfies readonly SourceError[];

/** What a run counts in a project, with its column's share of the width. */
const COUNTS = [
  ["servers", "connections.hetznerServers", 0.8],
  ["firewalls", "connections.hetznerFirewalls", 0.8],
  ["loadBalancers", "connections.hetznerLoadBalancers", 1.2],
  ["certificates", "connections.hetznerCertificatesHeader", 0.9],
] as const;

function readText(read: ProjectRead | null): string {
  if (read === null) return translate("connections.hetznerRead.pending");
  if (read.error === null) return translate("connections.hetznerRead.complete");
  const named = NAMED_ERRORS.find((error) => error === read.error);
  return translate(`connections.hetznerRead.${named ?? "incomplete"}`);
}

/** Every connected project, what the latest run read of it, and whether it was read in full. */
function Details({ connection }: { connection: Connection }) {
  const { t } = useTranslation("workspace-admin");
  if (connection.projects.length === 0) return null;
  const rows: ProjectRow[] = connection.projects.map((project, index) => ({ ...project, id: String(index) }));
  // A count of a project that was not read in full would read as the whole project.
  const counted = (project: Project) => (project.read !== null && project.read.error === null ? project.read : null);
  const columns: TableColumn<ProjectRow>[] = [
    {
      key: "id", header: t("connections.hetznerProject"), width: proportional(1.5, { minWidth: 0 }),
      renderCell: (project) => <Text weight="semibold">{project.name}</Text>,
    },
    ...COUNTS.map(([key, header, share]): TableColumn<ProjectRow> => ({
      key, header: t(header), width: proportional(share, { minWidth: 0 }),
      renderCell: (project) => {
        const read = counted(project);
        return read ? formatNumber(read[key]) : null;
      },
    })),
    {
      key: "read", header: t("connections.result"), width: proportional(1.4, { minWidth: 0 }),
      renderCell: (project) => <Quiet>{readText(project.read)}</Quiet>,
    },
  ];
  const narrowColumns: TableColumn<ProjectRow>[] = [{
    key: "id", header: t("connections.hetznerProject"), width: proportional(1),
    renderCell: (project) => {
      const read = counted(project);
      return (
        <TightStack>
          <Text weight="semibold">{project.name}</Text>
          {read && <InlineFacts items={COUNTS.map(([key, header]) => `${t(header)}: ${formatNumber(read[key])}`)} />}
          <Quiet>{readText(project.read)}</Quiet>
        </TightStack>
      );
    },
  }];
  return (
    <Region title={t("connections.hetznerProjects")}>
      <RegisterTable kind="log" aria-label={t("connections.hetznerProjects")} data={rows} idKey="id" columns={columns} narrowColumns={narrowColumns} />
    </Region>
  );
}

export const hetznerScreen: ConnectorScreenDefinition<Connection> = {
  provider: "hetzner",
  view: "hetzner",
  path: "/api/connectors/hetzner",
  tests: [
    { ruleId: "hetzner.server-admin-ports", titleKey: "connections.hetznerAdminPortsRule" },
    { ruleId: "hetzner.server-firewall", titleKey: "connections.hetznerFirewallRule" },
    { ruleId: "hetzner.server-backups", titleKey: "connections.hetznerBackupsRule" },
    { ruleId: "hetzner.load-balancer-https", titleKey: "connections.hetznerHttpsRule" },
    { ruleId: "hetzner.certificates-valid", titleKey: "connections.hetznerCertificatesRule" },
  ],
  targetId: (connection) => connection.target,
  exactTarget: true,
  // The connected projects stand in their own region.
  accountFacts: () => [],
  access: {
    grants: (connection) => connection.permissions,
    noun: "permission",
    get setupDescription() { return translate("connections.hetznerSetup"); },
    get connectedDescription() { return translate("connections.hetznerSetup"); },
    get refusedAdvice() { return translate("connections.hetznerRefused"); },
  },
  get consequence() { return translate("connections.hetznerRequired"); },
  runResult: (run: Run | null, ruleId) => {
    const result = run?.results.find(({ assessment }) => assessment.ruleId === ruleId);
    if (!result) return null;
    const { assessment, checkId } = result;
    return {
      outcome: assessment.outcome,
      coverage: assessment.coverage,
      coverageReasons: assessment.coverageReasons,
      missingParameters: assessment.missingParameters,
      checkId,
      // With a project unread, "2 of 2 passed" would read as a pass beside a test that is not one.
      summary: assessment.coverage === "complete" && assessment.inScope > 0
        ? translate("connections.hetznerSummary", { number: formatInlineCount(assessment.passing), total: formatInlineCount(assessment.inScope) })
        : null,
    };
  },
  failures: tokenFailures(() => providerDisplay.hetzner.label),
  secretSetting: "OPEN_COMPLIANCE_HETZNER_TOKEN_FILE",
  parameterNames: {
    get servers_without_backup_labels() { return translate("connections.hetznerBackupLabels"); },
    get min_certificate_days() { return translate("connections.hetznerMinDays"); },
  },
  get unsetParameterAdvice() { return translate("connections.unset"); },
  Details,
};
