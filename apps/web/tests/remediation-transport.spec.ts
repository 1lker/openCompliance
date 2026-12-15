import { expect, test } from "@playwright/test";
import { decodeRemediationTask, RemediationApiError } from "../src/remediation/remediationTransport";

function rawTask(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "71",
    sourceKind: "review_disposition",
    sourceId: "aws-backup-vault-lock-abc",
    checkId: "aws-backup-vault-lock-abc",
    title: "AWS Backup vaults enforce Vault Lock",
    provider: "aws",
    failedAt: "2026-12-07T09:00:00Z",
    owner: { id: "cara", displayName: "Cara Diaz", active: true },
    unowned: false,
    severity: "high",
    defaultDueOn: "2026-12-21",
    dueOn: "2026-12-21",
    dueReason: null,
    overdue: false,
    status: "open",
    closedBy: null,
    fixDocument: null,
    fixedAt: null,
    fixedBy: null,
    selfVerified: false,
    fixerMayVerify: false,
    verifiedAt: null,
    verifiedBy: null,
    checkDetail: {
      result: "not_applicable",
      description: "Every AWS Backup vault enforces Vault Lock.",
      observations: [{
        label: "Backup vaults",
        detail: "No backup vaults found in eu-west-1.",
        recordedAt: "2026-12-07T08:55:00Z",
      }],
    },
    history: [],
    ...overrides,
  };
}

test.describe("remediationTransport decoding", () => {
  test("decodes a not_applicable connector check and keeps its recorded provider", () => {
    const task = decodeRemediationTask(rawTask(), "71");
    expect(task.provider).toBe("aws");
    expect(task.checkDetail).toEqual({
      result: "not_applicable",
      description: "Every AWS Backup vault enforces Vault Lock.",
      observations: [{
        label: "Backup vaults",
        detail: "No backup vaults found in eu-west-1.",
        recordedAt: "2026-12-07T08:55:00Z",
      }],
    });
    expect(task.checkDetail?.selfReported).toBeUndefined();
  });

  test("decodes a self-reported not_applicable task without defaulting provider to github", () => {
    const selfReported = {
      ruleId: "backups.restore-tested",
      ruleTitle: "Backup restore tested",
      tokenName: "Backup script",
      coverage: "complete",
      coverageReason: null,
    };
    const task = decodeRemediationTask(rawTask({
      sourceId: "custom-abc",
      checkId: "custom-abc",
      title: "Backup restore tested",
      provider: null,
      checkDetail: {
        result: "not_applicable",
        description: "Restores the latest backup into a scratch instance.",
        observations: [],
        selfReported,
      },
    }), "71");

    expect(task.provider).toBeNull();
    expect(task.checkDetail?.result).toBe("not_applicable");
    expect(task.checkDetail?.selfReported).toEqual(selfReported);
  });

  test("decodes absent provider as null and rejects malformed provider, result or selfReported", () => {
    const withoutProvider = rawTask();
    delete withoutProvider.provider;
    expect(decodeRemediationTask(withoutProvider, "71").provider).toBeNull();

    expect(() => decodeRemediationTask(rawTask({ provider: "   " }), "71")).toThrow(RemediationApiError);
    expect(() => decodeRemediationTask(rawTask({ provider: 42 }), "71")).toThrow(RemediationApiError);

    expect(() => decodeRemediationTask(rawTask({
      checkDetail: { result: "unknown", description: "Desc", observations: [] },
    }), "71")).toThrow(RemediationApiError);

    expect(() => decodeRemediationTask(rawTask({
      checkDetail: {
        result: "not_applicable",
        description: "Desc",
        observations: [],
        selfReported: { ruleId: "r", coverage: "invalid" },
      },
    }), "71")).toThrow(RemediationApiError);
  });
});
