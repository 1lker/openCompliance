import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import type { Policy, PolicyRevision } from "../policies/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import AudiencePicker from "./AudiencePicker";
import {
  createPolicyDistributionRound,
  getPolicyDistribution,
  listAllActiveAudiencePeople,
  listAllAudienceGroups,
  type PolicyAudienceGroup,
  type PolicyDirectoryPerson,
  type PolicyDistributionOverview,
} from "./transport";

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
  const [groups, setGroups] = useState<PolicyAudienceGroup[]>([]);
  const [people, setPeople] = useState<PolicyDirectoryPerson[]>([]);
  const [overview, setOverview] = useState<PolicyDistributionOverview | null>(null);
  const [loading, setLoading] = useState(false);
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
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const onScopeErrorRef = useRef(onScopeError);
  onScopeErrorRef.current = onScopeError;

  useEffect(() => {
    if (!isOpen) return undefined;
    const controller = new AbortController();
    setLoading(true);
    setLoadError("");
    setSubmitError("");
    setDirty(false);
    setDueOn(undefined);
    setDueDateRejected(false);
    requestRef.current = undefined;

    void Promise.all([
      listAllAudienceGroups(access, withRequestTimeout(controller.signal)),
      listAllActiveAudiencePeople(access, withRequestTimeout(controller.signal)),
      getPolicyDistribution(access, policy.id, withRequestTimeout(controller.signal)),
    ]).then(
      ([loadedGroups, loadedPeople, loadedOverview]) => {
        if (controller.signal.aborted) return;
        setGroups(loadedGroups);
        setPeople(loadedPeople);
        setOverview(loadedOverview);
        setSelectedGroupIds(loadedOverview.audienceRules.groups.map((group) => group.id));
        setSelectedPersonIds(loadedOverview.audienceRules.people.filter((p) => p.active).map((p) => p.id));
        setDueMode("days");
        setDueDaysText(loadedOverview.settings.dueDays !== null ? String(loadedOverview.settings.dueDays) : "");
        setRenewalText(
          loadedOverview.settings.renewalIntervalMonths !== null
            ? String(loadedOverview.settings.renewalIntervalMonths)
            : "",
        );
        setSaveAsDefaults(true);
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
        setLoadError("Could not load audience groups and people. Close and retry.");
      },
    );

    return () => controller.abort();
  }, [access, isOpen, policy.id]);

  const parsedDueDays = parsePositiveInteger(dueDaysText);
  const parsedRenewal = parsePositiveInteger(renewalText);
  const hasAudience = selectedGroupIds.length > 0 || selectedPersonIds.length > 0;

  let disabledReason: string | undefined;
  if (loading) {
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
    if (submitting || loading || disabledReason) return;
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

    const controller = new AbortController();
    setSubmitting(true);
    setSubmitError("");
    try {
      const detail = await createPolicyDistributionRound(access, policy.id, input, requestId, withRequestTimeout(controller.signal));
      requestRef.current = undefined;
      setSubmitting(false);
      toast.done(
        `Round ${detail.round.roundNumber} issued to ${detail.counts.requiredTotal} ${detail.counts.requiredTotal === 1 ? "person" : "people"}.`,
      );
      onAssigned(detail.round.id);
    } catch (failure: unknown) {
      setSubmitting(false);
      if (isScopeFailure(failure)) {
        onScopeError(failure);
        onClose();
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
      isSubmitDisabled={loading || Boolean(loadError)}
      disabledReason={disabledReason}
      isDirty={dirty}
      error={submitError || loadError || undefined}
    >
      <Text color="secondary">
        Issuing a round snapshots the active audience and records each person&apos;s source and due date. Earlier recorded
        acknowledgements stay untouched.
      </Text>

      <AudiencePicker
        groups={groups}
        people={people}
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
        isLoading={loading}
        isDisabled={submitting || Boolean(loadError)}
      />

      <RadioList
        label="Due date"
        value={dueMode}
        isDisabled={submitting || loading}
        onChange={(next) => {
          setDueMode(next as DueMode);
          setDueDateRejected(false);
          setDirty(true);
        }}
      >
        <RadioListItem
          value="days"
          label="Due window (days)"
          description="Sets the due date from issue day and applies the same window to future joiners."
          align="first-line"
        />
        <RadioListItem
          value="date"
          label="Specific due date (UTC)"
          description="Sets one explicit due date for this round."
          align="first-line"
        />
      </RadioList>

      {dueMode === "days" ? (
        <TextInput
          label="Due window (days)"
          description="Calendar days after issue until acknowledgement is due (at least 1 day)."
          inputMode="numeric"
          placeholder="For example 14"
          value={dueDaysText}
          isDisabled={submitting || loading}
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
          isDisabled={submitting || loading}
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
        description="Optional cadence in months to open a renewal round on the same version."
        inputMode="numeric"
        placeholder="Leave empty for no periodic renewal"
        value={renewalText}
        isDisabled={submitting || loading}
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
        isDisabled={submitting || loading}
        onChange={(checked) => {
          setSaveAsDefaults(checked);
          setDirty(true);
        }}
      />
    </FormDrawer>
  );
}
