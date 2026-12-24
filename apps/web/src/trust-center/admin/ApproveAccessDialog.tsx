import { formatCount } from "../../ui/format";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { TRUST_CENTER_ACCESS_DAYS_MAX, requesterLabel, type TrustCenterAccessRequest } from "../types";

/**
 * DESIGN.md §1.6 FormDialog: approve a visitor's access request for a number of days. The
 * documents' current versions are pinned; a newer version published later does not change them.
 */
export default function ApproveAccessDialog({
  request,
  defaultDays,
  ndaSet,
  emailAvailable,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  request: TrustCenterAccessRequest;
  defaultDays: number;
  ndaSet: boolean;
  /** Whether this server can email the link to the requester. */
  emailAvailable: boolean;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (days: number) => void;
}) {
  const { t } = useTranslation("trust-center");
  const [days, setDays] = useState(String(defaultDays));
  const [problem, setProblem] = useState("");
  const titles = request.documents.filter((doc) => doc.published).map((doc) => doc.title);

  function submit() {
    if (busy) return;
    const value = Number(days.trim());
    if (!Number.isInteger(value) || value < 1 || value > TRUST_CENTER_ACCESS_DAYS_MAX) {
      setProblem(t("access.daysError", { max: formatCount(TRUST_CENTER_ACCESS_DAYS_MAX) }));
      return;
    }
    setProblem("");
    onSubmit(value);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("access.approve", { name: requesterLabel(request) })}
      subtitle={t("access.contact", { organisation: request.organisation, email: request.requesterEmail ?? "" })}
      submitLabel={t(emailAvailable ? "access.createEmail" : "access.create")}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <Text color="secondary">
        {t(ndaSet ? "access.downloadNda" : "access.download", { titles: titles.join(", ") })}
      </Text>
      <TextInput
        label={t("access.days")}
        inputMode="numeric"
        value={days}
        hasAutoFocus
        isDisabled={busy}
        onChange={(value) => {
          setDays(value);
          if (problem) setProblem("");
        }}
        status={problem ? { type: "error", message: problem } : undefined}
      />
    </FormDialog>
  );
}
