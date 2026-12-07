import { expect, test } from "@playwright/test";
import { closeTask, loadCheckTasks } from "../src/connector-remediation/transport";
import { parseRemediationPage } from "../src/remediation/decoders";
import { decodeRemediationTask, RemediationApiError } from "../src/remediation/remediationTransport";

const operator = { id: "operator-1", displayName: "Ada Operator", active: true };
const owner = { id: "operator-owner", displayName: "Priya Shah", active: true };
const disconnectedAt = "2026-12-05T10:00:00Z";
const closedAt = "2026-12-05T11:00:00Z";
const reason = "Connector retired after migration; task settled without proof.";

const closedWithoutProofWire = {
  id: "41",
  sourceKind: "connector_check",
  sourceId: "google-directory-2sv-1",
  checkId: "google-directory-2sv-1",
  title: "Super admin 2-Step Verification",
  targetName: "Google Workspace C03n7wnd",
  provider: "google_workspace",
  connectorDisconnected: true,
  connectorDisconnectedAt: disconnectedAt,
  closedConnectorDisconnectedAt: disconnectedAt,
  failedAt: "2026-12-01T09:00:00Z",
  owner,
  unowned: false,
  severity: "high",
  defaultDueOn: "2026-12-31",
  dueOn: "2026-12-31",
  dueReason: null,
  overdue: false,
  status: "closed_without_proof",
  closedBy: "without_proof",
  proofCheckId: null,
  proofCheckedAt: null,
  fixDocument: null,
  fixedAt: null,
  fixedBy: null,
  selfVerified: false,
  fixerMayVerify: false,
  checkDetail: {
    result: "failed",
    description: "Every super admin enforces 2-Step Verification.",
    observations: [],
  },
  closureNote: reason,
  vendor: null,
  verifiedAt: closedAt,
  verifiedBy: operator,
  history: [
    {
      kind: "assigned",
      actor: operator,
      owner,
      recordedAt: "2026-12-01T09:30:00Z",
      severity: "high",
      defaultDueOn: "2026-12-31",
      dueOn: "2026-12-31",
    },
    {
      kind: "closed_without_proof",
      actor: operator,
      owner: null,
      recordedAt: closedAt,
      note: reason,
    },
  ],
};

async function withMockFetch<T>(
  handler: (input: RequestInfo | URL, init?: RequestInit) => Response | Promise<Response>,
  run: () => Promise<T>,
): Promise<T> {
  const original = globalThis.fetch;
  globalThis.fetch = handler as typeof globalThis.fetch;
  try {
    return await run();
  } finally {
    globalThis.fetch = original;
  }
}

test.describe("remediation runtime decoders", () => {
  test("connector-remediation transport decodes closed_without_proof tasks, history, and disconnect fields", async () => {
    const tasks = await withMockFetch(
      () => new Response(JSON.stringify({
        workspaceId: "w-1",
        memberId: "operator-1",
        tasks: [closedWithoutProofWire],
        nextBefore: null,
      }), { status: 200, headers: { "Content-Type": "application/json" } }),
      () => loadCheckTasks("google-directory-2sv-1"),
    );

    expect(tasks).toHaveLength(1);
    const decoded = tasks[0];
    if (!decoded) throw new Error("expected decoded task");
    expect(decoded.status).toBe("closed_without_proof");
    expect(decoded.closedBy).toBe("without_proof");
    expect(decoded.closureNote).toBe(reason);
    expect(decoded.connectorDisconnected).toBe(true);
    expect(decoded.connectorDisconnectedAt).toBe(disconnectedAt);
    expect(decoded.closedConnectorDisconnectedAt).toBe(disconnectedAt);
    expect(decoded.history).toHaveLength(2);
    expect(decoded.history[1]?.kind).toBe("closed_without_proof");
    expect(decoded.history[1]?.note).toBe(reason);

    const closed = await withMockFetch(
      () => new Response(JSON.stringify(closedWithoutProofWire), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
      () => closeTask({ workspaceId: "w-1", memberId: "operator-1", role: "operator" }, "41", reason),
    );
    expect(closed.status).toBe("closed_without_proof");
    expect(closed.closedBy).toBe("without_proof");
  });

  test("connector-remediation transport rejects malformed disconnect fields and unknown status", async () => {
    await expect(
      withMockFetch(
        () => new Response(JSON.stringify({
          workspaceId: "w-1",
          memberId: "operator-1",
          tasks: [{ ...closedWithoutProofWire, connectorDisconnected: "yes" }],
          nextBefore: null,
        }), { status: 200, headers: { "Content-Type": "application/json" } }),
        () => loadCheckTasks("google-directory-2sv-1"),
      ),
    ).rejects.toBeInstanceOf(RemediationApiError);

    await expect(
      withMockFetch(
        () => new Response(JSON.stringify({
          workspaceId: "w-1",
          memberId: "operator-1",
          tasks: [{ ...closedWithoutProofWire, status: "unknown_status" }],
          nextBefore: null,
        }), { status: 200, headers: { "Content-Type": "application/json" } }),
        () => loadCheckTasks("google-directory-2sv-1"),
      ),
    ).rejects.toBeInstanceOf(RemediationApiError);
  });

  test("remediationTransport decodes closed_without_proof task records and history without throwing", () => {
    const decoded = decodeRemediationTask(closedWithoutProofWire, "41");
    expect(decoded.status).toBe("closed_without_proof");
    expect(decoded.closedBy).toBe("without_proof");
    expect(decoded.closureNote).toBe(reason);
    expect(decoded.connectorDisconnected).toBe(true);
    expect(decoded.connectorDisconnectedAt).toBe(disconnectedAt);
    expect(decoded.closedConnectorDisconnectedAt).toBe(disconnectedAt);
    expect(decoded.history).toHaveLength(2);
    expect(decoded.history[1]?.kind).toBe("closed_without_proof");
    expect(decoded.history[1]?.note).toBe(reason);

    expect(() => decodeRemediationTask({
      ...closedWithoutProofWire,
      connectorDisconnected: 1,
    })).toThrow(RemediationApiError);
    expect(() => decodeRemediationTask({
      ...closedWithoutProofWire,
      history: [{ kind: "bogus", actor: operator, owner: null, recordedAt: closedAt }],
    })).toThrow(RemediationApiError);
  });

  test("legacy GitHub remediation decoder accepts open and proof-verified tasks", () => {
    const parsed = parseRemediationPage({
      workspaceId: "w-1",
      memberId: "operator-1",
      nextBefore: null,
      tasks: [
        {
          id: "7",
          failureRunId: "1",
          failureCheckId: `github-approval-${"a".repeat(64)}`,
          observedAt: "2026-12-01T09:00:00Z",
          openedAt: "2026-12-01T09:10:00Z",
          assignedAt: "2026-12-01T09:10:00Z",
          ownerMemberId: owner.id,
          owner,
          proof: null,
          history: [
            {
              kind: "assigned",
              taskId: "7",
              actorMemberId: operator.id,
              actor: operator,
              ownerMemberId: owner.id,
              owner,
              proofRunId: null,
              proofCheckId: null,
              recordedAt: "2026-12-01T09:10:00Z",
            },
          ],
          historyTruncated: false,
        },
      ],
    });
    expect(parsed).not.toBeNull();
    expect(parsed?.tasks).toHaveLength(1);
    expect(parsed?.tasks[0]?.id).toBe("7");
  });
});
