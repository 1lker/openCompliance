import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { getPolicyDistribution, updatePolicyDistributionSettings } from "./transport";

function parseOptionalInt(raw: string, min: number, max: number): number | null | "invalid" {
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  if (!/^\d+$/.test(trimmed)) return "invalid";
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return "invalid";
  return parsed;
}

export default function PolicyDistributionSettingsDialog({
  access,
  policyId,
  policyTitle,
  isOpen,
  onClose,
  onSaved,
  onScopeError,
}: {
  access: WorkspaceAccess;
  policyId: string;
  policyTitle: string;
  isOpen: boolean;
  onClose: () => void;
  onSaved: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const toast = useActionToast();
  const [dueDaysText, setDueDaysText] = useState("");
  const [renewalText, setRenewalText] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const requestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  useEffect(() => {
    if (!isOpen) return undefined;
    const controller = new AbortController();
    setLoading(true);
    setError("");
    requestRef.current = undefined;
    void getPolicyDistribution(access, policyId, withRequestTimeout(controller.signal)).then(
      (overview) => {
        if (controller.signal.aborted) return;
        setDueDaysText(overview.settings.dueDays !== null ? String(overview.settings.dueDays) : "");
        setRenewalText(
          overview.settings.renewalIntervalMonths !== null
            ? String(overview.settings.renewalIntervalMonths)
            : "",
        );
        setLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setLoading(false);
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          onCloseRef.current();
          return;
        }
        setError("Could not load distribution settings. Try again.");
      },
    );
    return () => controller.abort();
  }, [access, isOpen, policyId]);

  const dueDays = parseOptionalInt(dueDaysText, 1, 365);
  const renewalMonths = parseOptionalInt(renewalText, 1, 60);

  let disabledReason: string | undefined;
  if (dueDays === "invalid") {
    disabledReason = "Due window must be a whole number between 1 and 365 days, or empty.";
  } else if (renewalMonths === "invalid") {
    disabledReason = "Renewal interval must be a whole number between 1 and 60 months, or empty.";
  }

  async function handleSubmit() {
    if (loading || submitting || disabledReason || dueDays === "invalid" || renewalMonths === "invalid") return;
    const input = {
      dueDays,
      renewalIntervalMonths: renewalMonths,
    };
    const key = JSON.stringify([policyId, input]);
    if (requestRef.current?.key !== key) {
      requestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = requestRef.current;

    const controller = new AbortController();
    setSubmitting(true);
    setError("");
    try {
      await updatePolicyDistributionSettings(access, policyId, input, requestId, withRequestTimeout(controller.signal));
      requestRef.current = undefined;
      setSubmitting(false);
      toast.done("Distribution settings saved.");
      onSaved();
      onClose();
    } catch (failure: unknown) {
      setSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeError(failure);
        onClose();
        return;
      }
      setError("Could not save distribution settings. Try again.");
    }
  }

  return (
    <FormDialog
      title="Distribution settings"
      subtitle={policyTitle}
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Save settings"
      isSubmitting={submitting}
      isSubmitDisabled={loading}
      disabledReason={disabledReason}
      error={error || undefined}
    >
      <Text color="secondary">
        Defaults apply when a material revision takes effect automatically, when joiners enter targeted groups, or when a
        renewal round opens.
      </Text>
      <TextInput
        label="Due window (days)"
        isOptional
        description="Calendar days after issue until acknowledgement is due (1 to 365)."
        inputMode="numeric"
        placeholder="Leave empty to require a date on each round"
        value={dueDaysText}
        isDisabled={loading || submitting}
        onChange={setDueDaysText}
        status={dueDays === "invalid" ? { type: "error", message: "Enter a whole number between 1 and 365." } : undefined}
      />
      <TextInput
        label="Periodic renewal interval (months)"
        isOptional
        description="Optional cadence (1 to 60 months) to open a renewal round on the same version."
        inputMode="numeric"
        placeholder="Leave empty for no periodic renewal"
        value={renewalText}
        isDisabled={loading || submitting}
        onChange={setRenewalText}
        status={
          renewalMonths === "invalid" ? { type: "error", message: "Enter a whole number between 1 and 60." } : undefined
        }
      />
    </FormDialog>
  );
}
