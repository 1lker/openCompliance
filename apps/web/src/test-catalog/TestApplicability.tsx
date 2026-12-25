import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Region, Timeline, TimelineEntry } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personName } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { decideApplicability, type Applicability } from "./applicability";

type Deciding = {
  access: WorkspaceAccess;
  ruleId: string;
  onChanged: (next: Applicability) => void;
  onAccessChange?: (error?: ApiError) => void;
};

function useDecide({ access, ruleId, onChanged, onAccessChange }: Deciding, onDone: () => void) {
  const { t } = useTranslation("security-operations");
  const toast = useActionToast();
  const saving = useMutation({
    mutationFn: (reason: string | null) => decideApplicability(access, ruleId, reason),
    onSuccess: (next, reason) => {
      onChanged(next);
      onDone();
      toast.done(t(reason === null ? "applicability.savedBack" : "applicability.saved"));
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange?.(failure as ApiError);
    },
  });
  const code = apiErrorCode(saving.error);
  const refusal = code === "test_gave_answer" ? "gaveAnswer" : code === "test_can_answer" ? "canAnswer" : "couldNotSave";
  const error = saving.isError ? t(`applicability.${refusal}`) : undefined;
  return { saving, error };
}

/** Marks a test that cannot give an answer as not applicable, with a reason. */
export function MarkNotApplicable(props: Deciding) {
  const { t } = useTranslation("security-operations");
  const [isOpen, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [isMissing, setMissing] = useState(false);
  const { saving, error } = useDecide(props, () => setOpen(false));
  if (!reachesSection(props.access, "decideApplicability")) return null;
  return (
    <>
      <Button label={t("applicability.mark")} variant="secondary" onClick={() => {
        saving.reset();
        setReason("");
        setMissing(false);
        setOpen(true);
      }} />
      <OverlayPresence value={isOpen || null}>
        <ReasonDialog
          title={t("applicability.mark")}
          consequence={t("applicability.consequence")}
          reasonLabel={t("applicability.reason")}
          reasonPlaceholder={t("applicability.placeholder")}
          reasonValue={reason}
          onReasonChange={setReason}
          reasonError={isMissing && !reason.trim() ? t("applicability.reasonMissing") : undefined}
          onMissing={reason.trim() ? undefined : () => setMissing(true)}
          actionLabel={t("applicability.mark")}
          actionVariant="primary"
          isSubmitting={saving.isPending}
          error={error}
          onClose={() => setOpen(false)}
          onSubmit={() => saving.mutate(reason.trim())}
        />
      </OverlayPresence>
    </>
  );
}

/** Every decision about whether a test applies, newest first, and the way to take the one in force back. */
export function TestApplicability({ applicability, ...props }: Partial<Omit<Deciding, "access">> & {
  access?: WorkspaceAccess;
  applicability: Applicability;
}) {
  const { t } = useTranslation("security-operations");
  const [isOpen, setOpen] = useState(false);
  const { access, ruleId, onChanged, onAccessChange } = props;
  if (applicability.decisions.length === 0) return null;
  const canTakeBack = applicability.notApplicable && access && ruleId && onChanged && reachesSection(access, "decideApplicability");
  return (
    <Region
      title={t("applicability.title")}
      actions={canTakeBack ? <Button label={t("applicability.takeBack")} variant="secondary" onClick={() => setOpen(true)} /> : undefined}
    >
      <Timeline aria-label={t("applicability.title")}>
        {applicability.decisions.map((decision) => (
          <TimelineEntry
            key={decision.id}
            icon={decision.applies ? "oc:withdrawn" : "oc:notApplicable"}
            title={t(decision.applies ? "applicability.takenBack" : "applicability.marked")}
            at={<DateText value={decision.decidedAt} />}
            by={[personName(decision.decidedBy)]}
          >
            {decision.reason && <WrittenText as="p">{decision.reason}</WrittenText>}
            {decision.answeredAt && (
              <Text as="p" color="secondary">
                <Trans ns="security-operations" i18nKey="applicability.answered" components={{ date: <DateText value={decision.answeredAt} /> }} />
              </Text>
            )}
          </TimelineEntry>
        ))}
      </Timeline>
      <OverlayPresence value={isOpen || null}>
        {canTakeBack && (
          <TakeBackDialog access={access} ruleId={ruleId} onChanged={onChanged} onAccessChange={onAccessChange} onClose={() => setOpen(false)} />
        )}
      </OverlayPresence>
    </Region>
  );
}

function TakeBackDialog({ onClose, ...props }: Deciding & { onClose: () => void }) {
  const { t } = useTranslation("security-operations");
  const { saving, error } = useDecide(props, onClose);
  return (
    <ConfirmDialog
      title={t("applicability.takeBackTitle")}
      description={t("applicability.takeBackBody")}
      actionLabel={t("applicability.takeBack")}
      isBusy={saving.isPending}
      error={error}
      onClose={onClose}
      onConfirm={() => saving.mutate(null)}
    />
  );
}
