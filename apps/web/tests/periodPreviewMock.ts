import type { Page } from "@playwright/test";

type Governing = { date: string; kind: string; digest?: string };

/**
 * Stands in for POST /api/audit-engagements/period-preview. The table maps a record id (or `checkId:digest`)
 * to the governing date the server would report; the answers follow the half-open UTC period.
 */
export async function mockPeriodPreview(
  page: Page,
  governing: Record<string, Governing | "unavailable">,
  requests: Array<Record<string, unknown>> = [],
) {
  await page.route("**/api/audit-engagements/period-preview", async (route) => {
    const body = route.request().postDataJSON() as {
      periodFrom?: string;
      periodUntil?: string;
      asOfOn?: string;
      records: Array<Record<string, string>>;
    };
    requests.push(body);
    const records = body.records.map((record) => {
      const id = record.checkId ?? record.reportId ?? record.manualEvidenceId ?? record.prowlerEvidenceId ?? record.pinId
        ?? record.policyId ?? "";
      const digestKey = record.checkId && record.evidenceRevisionDigest
        ? `${record.checkId}:${record.evidenceRevisionDigest}`
        : undefined;
      const baseEntry = governing[id];
      const entry = digestKey && digestKey in governing
        ? governing[digestKey]
        : digestKey && baseEntry && baseEntry !== "unavailable" && baseEntry.digest
          && baseEntry.digest !== record.evidenceRevisionDigest
          ? "unavailable"
          : baseEntry;
      const resolvedRecord = record.kind === "check"
        && !record.evidenceRevisionDigest
        && entry
        && entry !== "unavailable"
        && entry.digest
        ? { ...record, evidenceRevisionDigest: entry.digest }
        : record;
      if (!entry || entry === "unavailable") return { record: resolvedRecord, status: "unavailable" };
      const inside = body.asOfOn !== undefined
        ? entry.date <= body.asOfOn
        : entry.date >= body.periodFrom! && entry.date < body.periodUntil!;
      return {
        record: resolvedRecord,
        status: inside ? "in_period" : "outside_period",
        governingDate: entry.date,
        governingDateKind: entry.kind,
      };
    });
    await route.fulfill({ json: { access: { workspaceId: "alpha", memberId: "operator", role: "operator" }, records } });
  });
}
