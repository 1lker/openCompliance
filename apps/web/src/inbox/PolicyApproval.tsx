import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { PolicyReviewForm } from "../policies/PolicyDecisionForm";
import { invalidatePolicyData, policyKeys } from "../policies/queries";
import { refusedPlaceholders } from "../policies/templatesTransport";
import { readPolicy, writePolicy, type PolicyReview, type PolicyRevision } from "../policies/transport";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import type { InboxItem } from "./transport";

export function PolicyApproval({ access, item, policyId, onReviewed }: {
  access: WorkspaceAccess;
  item: InboxItem;
  policyId: string;
  onReviewed: () => void;
}) {
  const client = useQueryClient();
  const toast = useActionToast();
  const key = [...policyKeys.all(access), "inbox-review", policyId] as const;
  const policy = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readPolicy(access, policyId, withRequestTimeout(signal)),
  });
  // Pin the revision while the form is open, even if a background refresh replaces it.
  const [base, setBase] = useState<PolicyRevision>();
  const pending = useRef<{ payload: string; id: string } | null>(null);
  const save = useMutation({
    mutationFn: ({ revision, review }: { revision: PolicyRevision; review: PolicyReview }) => {
      const payload = JSON.stringify([revision.revision, review]);
      if (pending.current?.payload !== payload) pending.current = { payload, id: createRequestId() };
      return writePolicy(access, { kind: "review", base: revision, review }, pending.current.id,
        withRequestTimeout());
    },
    onSuccess: () => {
      setBase(undefined);
      invalidatePolicyData(client, access);
      void client.invalidateQueries({ queryKey: key, exact: true });
      toast.done("Policy review recorded");
      onReviewed();
    },
  });

  const revision = policy.data?.currentRevision;
  const eligible = policy.isSuccess && !policy.isFetching && !policy.data.policy.retiredAt
    && revision?.state === "in_review" && revision.submission
    && Date.parse(revision.submission.submittedAt) <= Date.parse(item.createdAt);
  if ((!eligible && !base) || save.isSuccess) return null;
  if (base && !policy.isFetching && !save.isPending && (!eligible || revision?.revision !== base.revision)) {
    setBase(undefined);
    return null;
  }
  return (
    <>
      <Button
        label="Approve"
        aria-label={`Approve: ${item.title}`}
        variant="secondary"
        size="sm"
        onClick={() => { save.reset(); setBase(revision); }}
      />
      {base && (
        <PolicyReviewForm
          revision={base}
          memberId={access.memberId}
          busy={save.isPending}
          error={save.isError ? "Could not record the review. Open the policy to check its latest revision." : ""}
          errorCode={apiErrorCode(save.error)}
          refusal={refusedPlaceholders(save.error)}
          onCancel={() => { if (!save.isPending) setBase(undefined); }}
          onSave={(review) => save.mutate({ revision: base, review })}
        />
      )}
    </>
  );
}
