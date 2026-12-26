import { useState } from "react";
import { useTranslation } from "react-i18next";
import AssessmentForm from "../assessments/AssessmentForm";
import { openDpiaDraft, useAssessments, type Version } from "../assessments/queries";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import DpiaRecordDrawer from "./DpiaRecordDrawer";
import type { DpiaRecord, ProcessingActivity } from "./types";

/** An activity's DPIA form: its unfinished draft when it has one, and else a new record. */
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
  // Kept from the first read, so a later one never takes away a form somebody is filling in.
  const [draft, setDraft] = useState<Version | null>();
  if (draft === undefined && !linked.isLoading) setDraft(openDpiaDraft(activity.id, linked.data?.records) ?? null);

  if (draft === undefined) {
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
        <RegionSkeleton label={t("processing.loadingDpia")} rows={4} />
      </FormDrawer>
    );
  }
  return draft ? (
    <AssessmentForm access={access} kind="dpia" previous={draft} continuesDraft close={onClose} saved={onSaved} />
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
