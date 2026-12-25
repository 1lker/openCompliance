import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { formatDate } from "../ui/format";
import { OutcomePanel, OutcomeSteps, type OutcomeStep } from "../ui/layout/OutcomePanel";
import { personName } from "../ui/Person";
import { awaitsSubmission, coveredBeforeAnswer, type EvidenceRequest } from "./evidenceRequestTransport";

type Say = TFunction<"controls-frameworks">;

/** Where the request stands, and what makes that weaker or harder than it sounds. */
function opening(t: Say, request: EvidenceRequest, isRetired: boolean): { lead: string; rest?: string } {
  if (coveredBeforeAnswer(request)) return { lead: t("requestSaysCovered") };
  if (awaitsSubmission(request)) {
    if (isRetired) return { lead: t("requestSaysRetired") };
    const isReturned = request.status === "returned";
    const date = formatDate(request.dueOn);
    const lead = request.overdue ? t(isReturned ? "requestSaysLateAgain" : "requestSaysLate", { date })
      : request.assignee && request.assigneeActive ? t("requestSaysWaits", { person: personName(request.assignee), date })
        : t("requestSaysWaitsUnnamed", { date });
    const rest = [
      isReturned && !request.overdue && t("requestSaysReturned"),
      !request.assigneeActive && t("requestSaysInactive"),
    ].filter(Boolean).join(" ");
    return { lead, rest: rest || undefined };
  }
  if (!request.review) return { lead: t(isRetired ? "requestSaysRetiredReview" : "requestSaysToReview") };
  const said = {
    accepted: t("requestSaysAccepted"),
    follow_up_requested: t("requestSaysFollowUp"),
    returned: t("requestSaysReturned"),
    rejected: t("requestSaysRejected"),
  }[request.review.decision];
  return { lead: said, rest: request.review.independent === false ? t("requestSaysNotIndependent") : undefined };
}

/** The first thing on an evidence request's page: where it stands as a sentence, then its steps from asking to review. */
export function EvidenceRequestOutcome({ request, isRetired }: {
  request: EvidenceRequest;
  /** The control is retired, and the server takes no submission or review for it any more. */
  isRetired: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const { submission, review, requestedBy } = request;
  const isWaiting = awaitsSubmission(request);
  const next = (key: string, label: string): OutcomeStep => isRetired ? { key, label, state: "todo" }
    : { key, label, state: request.overdue ? "late" : "now", date: request.dueOn, isDue: true };
  const steps: OutcomeStep[] = [
    { key: "requested", label: t("requested"), state: "done", date: request.requestedAt, note: requestedBy && personName(requestedBy) },
    submission
      ? { key: "submitted", label: t("submitted"), state: "done", date: submission.submittedAt,
        note: submission.submittedBy && personName(submission.submittedBy) }
      : next("submitted", t("submitted")),
    review
      ? { key: "reviewed", label: t("reviewed"), state: "done", date: review.reviewedAt, note: review.reviewedBy && personName(review.reviewedBy) }
      : { key: "reviewed", label: t("reviewed"), state: isWaiting || isRetired ? "todo" : "now" },
    // A returned submission starts a second round.
    ...(isWaiting && submission ? [next("again", t("requestNewSubmission"))] : []),
  ];
  return (
    <OutcomePanel {...opening(t, request, isRetired)}>
      {/* Evidence from elsewhere closed the request, so its open steps no longer lie ahead. */}
      {!coveredBeforeAnswer(request) && <OutcomeSteps label={t("requestSteps")} steps={steps} />}
    </OutcomePanel>
  );
}
