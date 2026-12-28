import { useState } from "react";
import { useTranslation } from "react-i18next";
import AssessmentForm from "../assessments/AssessmentForm";
import { fullFormDpia, openDpiaDraft, useAssessments, type Version } from "../assessments/queries";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { RetryButton } from "../privacy/PrivacyFeedback";
import { PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import DpiaRecordDrawer from "./DpiaRecordDrawer";
import type { DpiaRecord, ProcessingActivity } from "./types";

/** An activity's DPIA form: the full one with all it holds when its DPIA came from there, and else the short record. */
export function ActivityDpiaDrawer({ access, activity, latestDpia, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  activity: ProcessingActivity;
  latestDpia?: DpiaRecord | null;
  onClose: () => void;
  onSaved: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const linked = useAssessments(access, "dpia", { activity: activity.id, page: "1" });
  // Read again when it opens, because the page may hold what a colleague has replaced since. Kept from that read, so
  // a later one never takes away a form somebody is filling in.
  const [full, setFull] = useState<Version | null>();
  if (full === undefined && !linked.isFetching && !linked.isError) setFull(fullFormDpia(activity.id, linked.data?.records) ?? null);

  if (full === undefined) {
    return (
      <FormDrawer
        isOpen
        size="wide"
        title={t("processing.dpia")}
        subtitle={activity.name}
        onClose={onClose}
        onSubmit={() => undefined}
        cancelLabel={t("actions.cancel")}
        submitLabel={t("approval.send")}
        isSubmitDisabled
        isSubmitting={false}
        isDirty={false}
      >
        {linked.isError && !linked.isFetching ? (
          <PageFailure
            kind="load"
            title={t("assessment.load")}
            action={<RetryButton onClick={() => void linked.refetch()} />}
          />
        ) : (
          <RegionSkeleton label={t("processing.loadingDpia")} rows={4} />
        )}
      </FormDrawer>
    );
  }
  return full ? (
    <AssessmentForm
      access={access}
      kind="dpia"
      previous={full}
      title={t(openDpiaDraft(activity.id, [full]) ? "processing.continueDpiaDraft" : "processing.updateDpia")}
      close={onClose}
      saved={onSaved}
    />
  ) : (
    <DpiaRecordDrawer
      access={access}
      activity={activity}
      latestDpia={latestDpia}
      onClose={onClose}
      onSaved={onSaved}
      onAccessChange={onAccessChange}
    />
  );
}
