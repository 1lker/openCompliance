import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { MemberPerson } from "../people/useMemberPeople";
import { workspaceHref } from "../routes/paths";
import { ContentStack, InlineFacts, ItemLines, Region, Rows } from "../ui/layout";
import { DueText } from "../ui/status/DueText";
import { CalendarDate } from "../WorkspaceOverview";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";

type Schemas = components["schemas"];
type AttentionGroup = Schemas["AttentionGroup"];
type AttentionRow = Schemas["AttentionRow"];

type PolicyAttentionSummary = {
  asOfDate: string;
  overdue: AttentionGroup;
  renewals: AttentionGroup;
};

const HEADING_ID = "overdue-policy-acknowledgements-heading";
const NEEDS_ATTENTION_PATH = "/api/workspace/readiness/needs-attention";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function decodeAttentionRow(value: unknown): AttentionRow {
  if (!isRecord(value)) throw new ControlScopeError();
  const { id, label, recordKind, revision, since, ownerMemberId, ownerActive, owner, checkId, evidenceRevisionDigest, scopeEntries } = value;
  if (
    !isProgramRecordId(id) ||
    typeof label !== "string" ||
    !label.trim() ||
    recordKind !== "policy_acknowledgement" ||
    (revision !== null && (typeof revision !== "number" || !Number.isInteger(revision) || revision < 1)) ||
    (since !== null && typeof since !== "string") ||
    (ownerMemberId !== null && !isValidMemberId(ownerMemberId)) ||
    typeof ownerActive !== "boolean" ||
    (checkId !== null && checkId !== undefined && typeof checkId !== "string") ||
    (evidenceRevisionDigest !== null && evidenceRevisionDigest !== undefined && typeof evidenceRevisionDigest !== "string") ||
    !Array.isArray(scopeEntries)
  ) {
    throw new ControlScopeError();
  }
  const decodedOwner =
    ownerMemberId === null
      ? (owner === null || owner === undefined ? null : undefined)
      : personOf(owner, ownerMemberId);
  if (decodedOwner === undefined) throw new ControlScopeError();

  return {
    id,
    label,
    recordKind: recordKind as Schemas["AttentionRecordKind"],
    revision,
    since,
    ownerMemberId,
    ownerActive,
    owner: decodedOwner,
    checkId: (checkId as string | null | undefined) ?? null,
    evidenceRevisionDigest: (evidenceRevisionDigest as string | null | undefined) ?? null,
    scopeEntries: [],
  };
}

function decodeAttentionGroup(value: unknown): AttentionGroup {
  if (!isRecord(value) || !isCount(value.total) || typeof value.partial !== "boolean" || !Array.isArray(value.rows)) {
    throw new ControlScopeError();
  }
  return {
    total: value.total,
    partial: value.partial,
    rows: value.rows.map(decodeAttentionRow),
  };
}

async function readPolicyAttention(access: WorkspaceAccess, signal: AbortSignal): Promise<PolicyAttentionSummary> {
  const { payload, status } = await requestControlResponse(NEEDS_ATTENTION_PATH, access, { signal });
  if (status !== 200 || typeof payload.asOf !== "string" || !Number.isFinite(Date.parse(payload.asOf)) || !isRecord(payload.groups)) {
    throw new ControlScopeError();
  }
  const asOfDate = payload.asOf.slice(0, 10);
  if (!isControlDate(asOfDate)) throw new ControlScopeError();
  return {
    asOfDate,
    overdue: decodeAttentionGroup(payload.groups.overduePolicyAcknowledgements),
    renewals: decodeAttentionGroup(payload.groups.policyAcknowledgementRenewalsDue),
  };
}

function rowDate(since: string | null): string | null {
  if (!since) return null;
  const candidate = since.slice(0, 10);
  return isControlDate(candidate) ? candidate : null;
}

/**
 * Operator Home section showing policies with overdue acknowledgements and due periodic renewals,
 * backed by `GET /api/workspace/readiness/needs-attention` and gated behind `needsAttention`.
 */
export default function OverduePolicyAcknowledgements({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const query = useQuery({
    queryKey: ["needs-attention", "policy-acknowledgements", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => readPolicyAttention(access, bounded(signal)),
  });

  const authFailure =
    query.error instanceof ApiError && (query.error.status === 401 || query.error.status === 403)
      ? query.error
      : undefined;

  useEffect(() => {
    if (authFailure) onAccessChange(authFailure);
  }, [authFailure, onAccessChange]);

  const unavailable =
    query.error instanceof ControlScopeError ||
    (query.error instanceof ApiError && [401, 403, 404].includes(query.error.status));
  const failed = !unavailable && query.isError;
  const retry = useCallback(() => {
    void query.refetch();
  }, [query.refetch]);
  const loadedAt = query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : undefined;

  useHomeRead("overduePolicies", { failed, hasResult: Boolean(query.data), retry });

  if (unavailable) return null;

  if (failed && !query.data) {
    return (
      <Region title="Overdue policy acknowledgements" headingId={HEADING_ID} isFocusTarget>
        <Text color="secondary">Not available</Text>
      </Region>
    );
  }

  const summary = query.data;
  if (!summary) return null;
  if (summary.overdue.total === 0 && summary.renewals.total === 0) return null;

  const policiesAction = !lacksViewCapability(access, "policies") ? (
    <Link href={workspaceHref("policies")} hasUnderline>
      Open Policies
    </Link>
  ) : undefined;

  return (
    <Region
      title="Overdue policy acknowledgements"
      headingId={HEADING_ID}
      isFocusTarget
      meta={metaLine([
        summary.overdue.total > 0
          ? `${summary.overdue.total} ${summary.overdue.total === 1 ? "policy" : "policies"} with overdue recipients`
          : false,
        summary.renewals.total > 0
          ? `${summary.renewals.total} ${summary.renewals.total === 1 ? "renewal" : "renewals"} due`
          : false,
        <>
          As of <CalendarDate value={summary.asOfDate} /> (UTC)
        </>,
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={policiesAction}
    >
      <ContentStack>
        {summary.overdue.rows.length > 0 && (
          <Rows aria-label="Overdue policy acknowledgements">
            {summary.overdue.rows.map((row, index) => {
              const dueOn = rowDate(row.since);
              return (
                <ListItem
                  key={`overdue:${row.id}:${row.revision ?? 0}:${row.since ?? ""}:${index}`}
                  label={
                    <Link
                      href={workspaceHref("policies", {
                        policy: row.id,
                        tab: "acknowledgements",
                        status: "overdue",
                      })}
                      hasUnderline
                    >
                      {row.label}
                    </Link>
                  }
                  description={
                    <ItemLines>
                      <InlineFacts
                        tone="body"
                        items={[
                          dueOn ? (
                            <DueText key="due" date={dueOn} state="overdue" asOf={summary.asOfDate} />
                          ) : false,
                          row.revision !== null ? `Revision ${row.revision}` : false,
                          row.owner ? (
                            <MemberPerson
                              key="owner"
                              person={row.owner}
                              operator={row.ownerActive}
                              secondary="Owner"
                              inline
                            />
                          ) : false,
                        ]}
                      />
                    </ItemLines>
                  }
                />
              );
            })}
          </Rows>
        )}

        {summary.renewals.rows.length > 0 && (
          <Region level={3} title="Policy renewals due" headingId="policy-renewals-due-heading">
            <Rows aria-label="Policy renewals due">
              {summary.renewals.rows.map((row, index) => {
                const renewalOn = rowDate(row.since);
                return (
                  <ListItem
                    key={`renewal:${row.id}:${row.revision ?? 0}:${row.since ?? ""}:${index}`}
                    label={
                      <Link
                        href={workspaceHref("policies", {
                          policy: row.id,
                          tab: "acknowledgements",
                        })}
                        hasUnderline
                      >
                        {row.label}
                      </Link>
                    }
                    description={
                      <ItemLines>
                        <InlineFacts
                          tone="body"
                          items={[
                            renewalOn ? (
                              <DueText
                                key="renewal"
                                date={renewalOn}
                                state={renewalOn < summary.asOfDate ? "overdue" : "due_soon"}
                                asOf={summary.asOfDate}
                              />
                            ) : false,
                            row.revision !== null ? `Revision ${row.revision}` : false,
                            row.owner ? (
                              <MemberPerson
                                key="owner"
                                person={row.owner}
                                operator={row.ownerActive}
                                secondary="Owner"
                                inline
                              />
                            ) : false,
                          ]}
                        />
                      </ItemLines>
                    }
                  />
                );
              })}
            </Rows>
          </Region>
        )}
      </ContentStack>
    </Region>
  );
}
