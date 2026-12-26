import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { iso27001Href } from "../iso27001-isms/route";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Timeline, TimelineEntry } from "../ui/layout";
import { ConfirmDialog, ReasonDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBand } from "../ui/overlay/ResultCard";
import { personName } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { decideRequirement, type PackKey, type Requirement } from "./transport";

/** Article 5 of the EU and the UK GDPR: the principles every processing of personal data follows. */
const GDPR_PRINCIPLES = "ART-5";
const GDPR = ["eu-gdpr", "uk-gdpr"];
/** The common criteria, which every SOC 2 report covers. */
const SOC2_COMMON_CRITERIA = "aicpa-soc2-security";

/** Whether auditors expect the requirement of everybody, so leaving it out needs a reason they accept. */
function isAlwaysExpected({ origin, framework }: PackKey, { identifier }: Requirement): boolean {
  return origin === "shipped"
    && (framework === SOC2_COMMON_CRITERIA || (GDPR.includes(framework) && identifier === GDPR_PRINCIPLES));
}

type Deciding = {
  access: WorkspaceAccess;
  pack: PackKey;
  requirement: Requirement;
  /** The framework's requirements and figure are read again. */
  onDecided: () => void;
  onAccessChange: (error?: ApiError) => void;
};

function useDecide({ access, pack, requirement, onDecided, onAccessChange }: Deciding, onDone: () => void) {
  const { t } = useTranslation("controls-frameworks");
  const toast = useActionToast();
  const saving = useMutation({
    mutationFn: (reason: string | null) => decideRequirement(access, pack, requirement.identifier, reason),
    onSuccess: (_, reason) => {
      onDecided();
      onDone();
      toast.done(t(reason === null ? "requirementApplicability.savedBack" : "requirementApplicability.saved", { value: requirement.identifier }));
    },
    onError: (failure) => {
      if (isAuthError(failure)) onAccessChange(failure as ApiError);
    },
  });
  const changed = apiErrorCode(saving.error) === "pack_superseded" || apiErrorCode(saving.error) === "pack_inactive";
  const error = saving.isError ? t(`requirementApplicability.${changed ? "packChanged" : "couldNotSave"}`) : undefined;
  return { saving, error };
}

/** Whether this member may decide here that the requirement does not apply. */
export function mayDecideRequirement(access: WorkspaceAccess, requirement: Requirement): boolean {
  return requirement.decidedHere && reachesSection(access, "decideRequirementApplicability");
}

/** Marks one requirement as not applicable, with a reason. */
export function MarkRequirementNotApplicable(props: Deciding) {
  const { t } = useTranslation("controls-frameworks");
  const [isOpen, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [isMissing, setMissing] = useState(false);
  const { saving, error } = useDecide(props, () => setOpen(false));
  return (
    <>
      <Button label={t("requirementApplicability.mark")} variant="secondary" onClick={() => {
        saving.reset();
        setReason("");
        setMissing(false);
        setOpen(true);
      }} />
      <OverlayPresence value={isOpen || null}>
        <ReasonDialog
          title={t("requirementApplicability.markTitle", { value: props.requirement.identifier })}
          consequence={[
            t("requirementApplicability.consequence"),
            isAlwaysExpected(props.pack, props.requirement) && t("requirementApplicability.auditorQuestions"),
          ].filter(Boolean).join(" ")}
          reasonLabel={t("requirementApplicability.reason")}
          reasonPlaceholder={t("requirementApplicability.placeholder")}
          reasonValue={reason}
          onReasonChange={setReason}
          reasonError={isMissing && !reason.trim() ? t("requirementApplicability.reasonMissing") : undefined}
          onMissing={reason.trim() ? undefined : () => setMissing(true)}
          actionLabel={t("requirementApplicability.mark")}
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

/** Every decision about whether a requirement applies, newest first, and the way to take the one in force back. */
export function RequirementApplicability(props: Deciding) {
  const { t } = useTranslation("controls-frameworks");
  const [isOpen, setOpen] = useState(false);
  const { access, requirement } = props;
  const { applicability } = requirement;
  if (!applicability) return null;
  const { inStatement, notApplicable, decisions } = applicability;
  const canTakeBack = notApplicable && !inStatement && mayDecideRequirement(access, requirement);
  const action = inStatement
    ? <Button label={t("requirementApplicability.openStatement")} variant="secondary" href={iso27001Href({ section: "soa" })} />
    : canTakeBack
      ? <Button label={t("requirementApplicability.takeBack")} variant="secondary" onClick={() => setOpen(true)} />
      : undefined;
  return (
    <PeekBand title={t("applicability")} actions={action}>
      <Timeline aria-label={t("applicability")}>
        {decisions.map((decision) => (
          <TimelineEntry
            key={`${decision.decidedAt}:${decision.applies}`}
            icon={decision.applies ? "oc:withdrawn" : "oc:notApplicable"}
            title={t(decision.applies ? "requirementApplicability.takenBack"
              : inStatement ? "requirementApplicability.leftOutInStatement" : "requirementApplicability.marked")}
            at={<DateText value={decision.decidedAt} />}
            by={[personName(decision.decidedBy)]}
          >
            {decision.reason
              ? <WrittenText as="p">{decision.reason}</WrittenText>
              : !decision.applies && <Text as="p" color="secondary">{t("requirementApplicability.noReason")}</Text>}
          </TimelineEntry>
        ))}
      </Timeline>
      <OverlayPresence value={isOpen || null}>
        {canTakeBack && <TakeBackDialog {...props} onClose={() => setOpen(false)} />}
      </OverlayPresence>
    </PeekBand>
  );
}

function TakeBackDialog({ onClose, ...props }: Deciding & { onClose: () => void }) {
  const { t } = useTranslation("controls-frameworks");
  const { saving, error } = useDecide(props, onClose);
  return (
    <ConfirmDialog
      title={t("requirementApplicability.takeBackTitle")}
      description={t("requirementApplicability.takeBackBody", { value: props.requirement.identifier })}
      actionLabel={t("requirementApplicability.takeBack")}
      isBusy={saving.isPending}
      error={error}
      onClose={onClose}
      onConfirm={() => saving.mutate(null)}
    />
  );
}
