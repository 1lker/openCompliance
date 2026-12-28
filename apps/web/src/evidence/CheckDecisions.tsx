import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import { ConfirmationEntry } from "../people-register/ConfirmationEntry";
import { checkBasisKey, hasUnanswerableGap, readCheckBasis, type Applicability, type CheckBasis } from "../test-catalog/applicability";
import { LeftOutResources } from "../test-catalog/LeftOutResources";
import { MarkNotApplicable, TestApplicability } from "../test-catalog/TestApplicability";
import { Timeline, PageFailure, Region } from "../ui/layout";

/**
 * The members' decisions a check's result stands on: whether its test applies, which resources were left out of it, and
 * who confirmed the people list it was judged by, each with its reason and history. An auditor reads the same.
 */
export function CheckBasisHistory({ basis, ...deciding }: {
  basis: CheckBasis;
  access?: WorkspaceAccess;
  ruleId?: string;
  onChanged?: (next: Applicability) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  const { applicability, peopleList, leftOut } = basis;
  return (
    <>
      {applicability && <TestApplicability {...deciding} applicability={applicability} />}
      <LeftOutResources resources={leftOut} access={deciding.access} />
      {peopleList && (
        <Region title={t("applicability.peopleList")}>
          <Timeline aria-label={t("applicability.peopleList")}>
            {[peopleList.confirmation, ...peopleList.others].map((item) => (
              <ConfirmationEntry key={item.id} confirmation={item} title={t("applicability.listConfirmed")} />
            ))}
          </Timeline>
        </Region>
      )}
    </>
  );
}

/** A check's outcome with the decisions behind it, and the way to say that its test does not apply. */
export function CheckDecisions({ check, access, onAccessChange, children }: {
  check: Check;
  access?: WorkspaceAccess;
  onAccessChange?: (error?: ApiError) => void;
  /** The check's outcome, given the button that says its test does not apply where that can be decided. */
  children: (mark?: ReactNode) => ReactNode;
}) {
  const { t } = useTranslation("security-operations");
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: access ? checkBasisKey(access, check.id) : ["check-basis"],
    queryFn: ({ signal }) => readCheckBasis(check.id, signal),
    enabled: access !== undefined && access.workspaceId !== "demo" && Boolean(check.source),
  });
  const basis = query.data;
  const ruleId = basis?.ruleId ?? undefined;
  const changed = (applicability: Applicability) => {
    if (access) queryClient.setQueryData<CheckBasis>(checkBasisKey(access, check.id), (known) => known && { ...known, applicability });
  };
  const canMark = access && ruleId && !basis?.applicability?.notApplicable && check.status === "insufficient_evidence"
    && hasUnanswerableGap(check.source?.coverageReasons ?? []);
  return (
    <>
      {children(canMark ? <MarkNotApplicable access={access} ruleId={ruleId} onChanged={changed} onAccessChange={onAccessChange} /> : undefined)}
      {query.isError && (
        <PageFailure kind="load" title={t("applicability.loadError")} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />
      )}
      {basis && <CheckBasisHistory basis={basis} access={access} ruleId={ruleId} onChanged={changed} onAccessChange={onAccessChange} />}
    </>
  );
}
