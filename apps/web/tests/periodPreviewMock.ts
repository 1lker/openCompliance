import type { Page } from "@playwright/test";

type Governing = { date: string; kind: string };

/**
 * Stands in for POST /api/audit-engagements/period-preview. The table maps a record id to the
 * governing date the server would report; the answers follow the half-open UTC period.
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
      const entry = governing[id];
      if (!entry || entry === "unavailable") return { record, status: "unavailable" };
      const inside = body.asOfOn !== undefined
        ? entry.date <= body.asOfOn
        : entry.date >= body.periodFrom! && entry.date < body.periodUntil!;
      return {
        record,
        status: inside ? "in_period" : "outside_period",
        governingDate: entry.date,
        governingDateKind: entry.kind,
      };
    });
    await route.fulfill({ json: { access: { workspaceId: "alpha", memberId: "operator", role: "operator" }, records } });
  });
}
