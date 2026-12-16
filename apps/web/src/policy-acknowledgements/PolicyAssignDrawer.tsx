import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import type { Policy, PolicyRevision } from "../policies/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import AudiencePicker from "./AudiencePicker";
import {
  createPolicyDistributionRound,
  getPolicyDistribution,
  type PolicyDistributionOverview,
} from "./transport";
import { useAudienceGroupsPicker } from "./useAudienceGroupsPicker";
import { useAudiencePeoplePicker } from "./useAudiencePeoplePicker";

type DueMode = "days" | "date";

const INT32_UPPER_BOUND = 2_147_483_647;

function parsePositiveInteger(raw: string): number | null | "invalid" {
  const trimmed = raw.trim();
  if (trimmed === "") return null;
  if (!/^\d+$/.test(trimmed)) return "invalid";
  const value = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(value) || value < 1 || value > INT32_UPPER_BOUND) return "invalid";
  return value;
}

export default function PolicyAssignDrawer({
  access,
  policy,
  inForceRevision,
  isOpen,
  onClose,
  onAssigned,
  onScopeError,
}: {
  access: WorkspaceAccess;
  policy: Policy;
  inForceRevision: PolicyRevision;
  isOpen: boolean;
  onClose: () => void;
  onAssigned: (roundId: string) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const toast = useActionToast();
  const [overview, setOverview] = useState<PolicyDistributionOverview | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [loadError, setLoadError] = useState("");

  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);
  const [selectedPersonIds, setSelectedPersonIds] = useState<string[]>([]);
  const [dueMode, setDueMode] = useState<DueMode>("days");
  const [dueDaysText, setDueDaysText] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString | undefined>(undefined);
  const [dueDateRejected, setDueDateRejected] = useState(false);
  const [renewalText, setRenewalText] = useState("");
  const [saveAsDefaults, setSaveAsDefaults] = useState(true);
  const [dirty, setDirty] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const requestRef = useRef<{ key: string; id: string } | undefined>(undefined);
  const submitAbortRef = useRef<AbortController | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onAssignedRef = useRef(onAssigned);
  onAssignedRef.current = onAssigned;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  const handlePickerScopeError = useCallback((failure: unknown) => {
    onScopeErrorRef.current(failure);
    onCloseRef.current();
  }, []);

  const seedGroups = useMemo(() => overview?.audienceRules.groups, [overview]);
  const seedPeople = useMemo(
    () => overview?.audienceRules.people.filter((person) => person.active),
    [overview],
  );

  const groupsPicker = useAudienceGroupsPicker({
    access,
    enabled: isOpen,
    seedGroups,
    onScopeError: handlePickerScopeError,
  });
  const peoplePicker = useAudiencePeoplePicker({
    access,
    enabled: isOpen,
    activeOnly: true,
    seedPeople,
    onScopeError: handlePickerScopeError,
  });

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
    setOverview(null);
    setSelectedGroupIds([]);
    setSelectedPersonIds([]);
    setOverviewLoading(true);
    setLoadError("");
    setSubmitError("");
    setDirty(false);
    setDueOn(undefined);
    setDueDateRejected(false);
    requestRef.current = undefined;

    void getPolicyDistribution(access, policy.id, withRequestTimeout(controller.signal)).then(
      (loadedOverview) => {
        if (controller.signal.aborted) return;
        setOverview(loadedOverview);
        setSelectedGroupIds(loadedOverview.audienceRules.groups.map((group) => group.id));
        setSelectedPersonIds(loadedOverview.audienceRules.people.filter((person) => person.active).map((person) => person.id));
        setDueMode("days");
        setDueDaysText(loadedOverview.settings.dueDays !== null ? String(loadedOverview.settings.dueDays) : "");
        setRenewalText(
          loadedOverview.settings.renewalIntervalMonths !== null
            ? String(loadedOverview.settings.renewalIntervalMonths)
            : "",
        );
        setSaveAsDefaults(true);
        setOverviewLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        setOverviewLoading(false);
        if (isScopeFailure(failure)) {
          onScopeErrorRef.current(failure);
          onCloseRef.current();
          return;
        }
        setLoadError("Could not load audience groups and people. Close and retry.");
      },
    );

    return () => controller.abort();
  }, [access, isOpen, policy.id]);

  const parsedDueDays = parsePositiveInteger(dueDaysText);
  const parsedRenewal = parsePositiveInteger(renewalText);
  const hasAudience = selectedGroupIds.length > 0 || selectedPersonIds.length > 0;

  let disabledReason: string | undefined;
  if (overviewLoading) {
    disabledReason = undefined;
  } else if (!hasAudience) {
    disabledReason = "Select at least one group or person.";
  } else if (dueMode === "days") {
    if (parsedDueDays === null || parsedDueDays === "invalid") {
      disabledReason = "Enter a due window of at least 1 day.";
    }
  } else if (dueDateRejected || !dueOn) {
    disabledReason = "Choose a valid UTC due date.";
  }
  if (!disabledReason && parsedRenewal === "invalid") {
    disabledReason = "Enter a renewal interval of at least 1 month, or leave it empty.";
  }

  async function handleSubmit() {
    if (submitting || overviewLoading || disabledReason) return;
    const trigger = overview && overview.rounds.length > 0 ? "reissue" : "initial";
    const input = {
      trigger: trigger as "initial" | "reissue",
      groupIds: selectedGroupIds,
      personIds: selectedPersonIds,
      dueDays: dueMode === "days" && typeof parsedDueDays === "number" ? parsedDueDays : null,
      dueOn: dueMode === "date" && dueOn ? dueOn : null,
      renewalIntervalMonths: typeof parsedRenewal === "number" ? parsedRenewal : null,
      saveAsPolicyDefaults: saveAsDefaults,
    };
    const key = JSON.stringify([policy.id, input]);
    if (requestRef.current?.key !== key) {
      requestRef.current = { key, id: createRequestId() };
    }
    const { id: requestId } = requestRef.current;

    submitAbortRef.current?.abort();
    const controller = new AbortController();
    submitAbortRef.current = controller;
    setSubmitting(true);
    setSubmitError("");
    try {
      const detail = await createPolicyDistributionRound(
        access,
        policy.id,
        input,
        requestId,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      requestRef.current = undefined;
      setSubmitting(false);
      toast.done(
        `Round ${detail.round.roundNumber} issued to ${detail.counts.requiredTotal} ${detail.counts.requiredTotal === 1 ? "person" : "people"}.`,
      );
      onAssignedRef.current(detail.round.id);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      setSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeErrorRef.current(failure);
        // A refused distribution stays in the drawer with what was chosen while the drawer holds the refusal.
        if (isAuthError(failure)) stopUnlessDeferred(() => onCloseRef.current());
        else onCloseRef.current();
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "policy_audience_required") {
        setSubmitError("Select at least one active person or group with active members.");
      } else if (code === "policy_distribution_due_date_required") {
        setSubmitError("Enter a due window or choose a specific due date.");
      } else if (code === "policy_revision_not_in_force") {
        setSubmitError("Only a policy revision currently in force can be distributed.");
      } else if (code === "request_id_reused") {
        requestRef.current = undefined;
        setSubmitError("This request conflicts with a prior distribution. Review your selections and retry.");
      } else {
        setSubmitError("Could not distribute this policy revision. Try again.");
      }
    } finally {
      if (submitAbortRef.current === controller) submitAbortRef.current = null;
    }
  }

  return (
    <FormDrawer
      title="Assign policy"
      subtitle={`Distributes revision ${inForceRevision.revision} of ${policy.title}`}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Assign policy"
      isSubmitting={submitting}
      isSubmitDisabled={overviewLoading || Boolean(loadError)}
      disabledReason={disabledReason}
      isDirty={dirty}
      error={submitError || loadError || undefined}
    >
      <FormSection title="Audience">
      <AudiencePicker
        groups={groupsPicker.groups}
        people={peoplePicker.people}
        knownGroupsById={groupsPicker.knownById}
        knownPeopleById={peoplePicker.knownById}
        selectedGroupIds={selectedGroupIds}
        selectedPersonIds={selectedPersonIds}
        onGroupsChange={(next) => {
          setSelectedGroupIds(next);
          setDirty(true);
        }}
        onPeopleChange={(next) => {
          setSelectedPersonIds(next);
          setDirty(true);
        }}
        groupsHasMore={groupsPicker.hasMore}
        groupsLoadingMore={groupsPicker.loadingMore}
        onLoadMoreGroups={groupsPicker.loadMore}
        groupsError={groupsPicker.error || undefined}
        onRetryGroups={groupsPicker.retry}
        peopleHasMore={peoplePicker.hasMore}
        peopleHasMultiplePages={peoplePicker.hasMultiplePages}
        peopleLoading={peoplePicker.loading}
        peopleLoadingMore={peoplePicker.loadingMore}
        onLoadMorePeople={peoplePicker.loadMore}
        peopleSearchQuery={peoplePicker.searchQuery}
        onPeopleSearchChange={peoplePicker.setSearchQuery}
        peopleError={peoplePicker.error || undefined}
        onRetryPeople={peoplePicker.retry}
        isLoading={overviewLoading || (!groupsPicker.hasLoaded && groupsPicker.loading)}
        isDisabled={submitting || Boolean(loadError)}
      />
      </FormSection>

      <FormSection title="Schedule">
      <RadioList
        label="Due date"
        value={dueMode}
        isDisabled={submitting || overviewLoading}
        onChange={(next) => {
          setDueMode(next as DueMode);
          setDueDateRejected(false);
          setDirty(true);
        }}
      >
        <RadioListItem
          value="days"
          label="Days after issue"
          description="Applies the same window to future joiners."
          align="first-line"
        />
        <RadioListItem
          value="date"
          label="Specific date (UTC)"
          description="One fixed due date for this round."
          align="first-line"
        />
      </RadioList>

      {dueMode === "days" ? (
        <TextInput
          label="Due window (days)"
          description="Calendar days after issue until acknowledgement is due."
          inputMode="numeric"
          value={dueDaysText}
          isDisabled={submitting || overviewLoading}
          onChange={(value) => {
            setDueDaysText(value);
            setDirty(true);
          }}
          status={
            parsedDueDays === "invalid"
              ? { type: "error", message: "Enter a whole number of at least 1." }
              : undefined
          }
        />
      ) : (
        <DateField
          label="Due date (UTC)"
          description="Recipients who have not acknowledged by the day after this date become overdue."
          presentation="popover"
          value={dueOn}
          isDisabled={submitting || overviewLoading}
          onChange={(value) => {
            setDueOn(value);
            setDirty(true);
          }}
          onEntryErrorChange={(entry) => setDueDateRejected(entry !== null)}
        />
      )}

      <TextInput
        label="Periodic renewal interval (months)"
        isOptional
        description="Opens a new round on the same version."
        inputMode="numeric"
        placeholder="Leave empty for no renewal"
        value={renewalText}
        isDisabled={submitting || overviewLoading}
        onChange={(value) => {
          setRenewalText(value);
          setDirty(true);
        }}
        status={
          parsedRenewal === "invalid"
            ? { type: "error", message: "Enter a whole number of at least 1, or leave empty." }
            : undefined
        }
      />

      <CheckboxInput
        label="Save audience and due window as policy defaults"
        description="Reused automatically when a material revision takes effect or a renewal round opens."
        value={saveAsDefaults}
        isDisabled={submitting || overviewLoading}
        onChange={(checked) => {
          setSaveAsDefaults(checked);
          setDirty(true);
        }}
      />
      </FormSection>
    </FormDrawer>
  );
}
