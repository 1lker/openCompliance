import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { FormDialog } from "../ui/overlay/Dialogs";
import { getPolicyDistribution, updatePolicyDistributionSettings } from "./transport";

const INT32_UPPER_BOUND = 2_147_483_647;

function parseOptionalInt(raw: string): number | null | "invalid" {
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  if (!/^\d+$/.test(trimmed)) return "invalid";
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > INT32_UPPER_BOUND) return "invalid";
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
  const submitAbortRef = useRef<AbortController | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onSavedRef = useRef(onSaved);
  onSavedRef.current = onSaved;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  useEffect(() => {
    if (!isOpen) {
      submitAbortRef.current?.abort();
      submitAbortRef.current = null;
      setSubmitting(false);
    }
  }, [isOpen]);

  useEffect(() => () => {
    submitAbortRef.current?.abort();
    submitAbortRef.current = null;
  }, []);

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

  const dueDays = parseOptionalInt(dueDaysText);
  const renewalMonths = parseOptionalInt(renewalText);

  let disabledReason: string | undefined;
  if (dueDays === "invalid") {
    disabledReason = "Due window must be a whole number of at least 1 day, or empty.";
  } else if (renewalMonths === "invalid") {
    disabledReason = "Renewal interval must be a whole number of at least 1 month, or empty.";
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

    submitAbortRef.current?.abort();
    const controller = new AbortController();
    submitAbortRef.current = controller;
    setSubmitting(true);
    setError("");
    try {
      await updatePolicyDistributionSettings(access, policyId, input, requestId, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      requestRef.current = undefined;
      setSubmitting(false);
      toast.done("Distribution settings saved.");
      onSavedRef.current();
      onCloseRef.current();
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") {
        requestRef.current = undefined;
        setError("This request conflicted with a prior settings update. Review your entries and try again.");
      } else {
        setError("Could not save distribution settings. Try again.");
      }
    } finally {
      if (submitAbortRef.current === controller) submitAbortRef.current = null;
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
        description="Calendar days after issue until acknowledgement is due (at least 1 day)."
        inputMode="numeric"
        placeholder="Leave empty to require a date on each round"
        value={dueDaysText}
        isDisabled={loading || submitting}
        onChange={setDueDaysText}
        status={dueDays === "invalid" ? { type: "error", message: "Enter a whole number of at least 1." } : undefined}
      />
      <TextInput
        label="Periodic renewal interval (months)"
        isOptional
        description="Optional cadence in months to open a renewal round on the same version."
        inputMode="numeric"
        placeholder="Leave empty for no periodic renewal"
        value={renewalText}
        isDisabled={loading || submitting}
        onChange={setRenewalText}
        status={
          renewalMonths === "invalid" ? { type: "error", message: "Enter a whole number of at least 1." } : undefined
        }
      />
    </FormDialog>
  );
}
