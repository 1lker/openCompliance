import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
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
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import AudiencePicker from "./AudiencePicker";
import NewAudienceGroupDrawer from "./NewAudienceGroupDrawer";
import {
  createPolicyDistributionRound,
  getPolicyDistribution,
  type PolicyDistributionOverview,
} from "./transport";
import { useAudienceGroupsPicker } from "./useAudienceGroupsPicker";
import { useAudiencePeoplePicker } from "./useAudiencePeoplePicker";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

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
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const [overview, setOverview] = useState<PolicyDistributionOverview | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [loadErrorKey, setLoadErrorKey] = useState("");
  const loadError = loadErrorKey && t(loadErrorKey);

  const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>([]);
  const [selectedPersonIds, setSelectedPersonIds] = useState<string[]>([]);
  const [dueMode, setDueMode] = useState<DueMode>("days");
  const [dueDaysText, setDueDaysText] = useState("");
  const [dueOn, setDueOn] = useState<ISODateString | undefined>(undefined);
  const [dueDateRejected, setDueDateRejected] = useState(false);
  const [renewalText, setRenewalText] = useState("");
  const [saveAsDefaults, setSaveAsDefaults] = useState(true);
  const [dirty, setDirty] = useState(false);

  /** The form for a new group stands in for this one, which keeps what was entered. */
  const [creatingGroup, setCreatingGroup] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitErrorKey, setSubmitErrorKey] = useState("");
  const submitError = submitErrorKey && t(submitErrorKey);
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
      setCreatingGroup(false);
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
    setLoadErrorKey("");
    setSubmitErrorKey("");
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
        setLoadErrorKey("ack.loadAudienceFailed");
      },
    );

    return () => controller.abort();
  }, [access, isOpen, policy.id]);

  const parsedDueDays = parsePositiveInteger(dueDaysText);
  const parsedRenewal = parsePositiveInteger(renewalText);
  const hasAudience = selectedGroupIds.length > 0 || selectedPersonIds.length > 0;


  async function handleSubmit() {
    if (submitting || overviewLoading) return;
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
    setSubmitErrorKey("");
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
      toast.done(t("ack.roundIssuedTo", {
        round: formatInlineCount(detail.round.roundNumber),
        count: detail.counts.requiredTotal,
        value: formatInlineCount(detail.counts.requiredTotal),
      }));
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
        setSubmitErrorKey("ack.selectActiveAudience");
      } else if (code === "policy_distribution_due_date_required") {
        setSubmitErrorKey("ack.chooseDeadline");
      } else if (code === "invalid_due_date") {
        setSubmitErrorKey("policies.chooseTodayOrALaterDate");
      } else if (code === "policy_revision_not_in_force") {
        setSubmitErrorKey("ack.inForceOnly");
      } else if (code === "request_id_reused") {
        requestRef.current = undefined;
        setSubmitErrorKey("ack.distributionConflict");
      } else {
        setSubmitErrorKey("ack.distributionFailed");
      }
    } finally {
      if (submitAbortRef.current === controller) submitAbortRef.current = null;
    }
  }

  const { showMissing, missingStatus } = useMissingInput(overviewLoading ? null
    : !hasAudience ? ["audience", t("ack.selectAudience")]
      : dueMode === "days" && typeof parsedDueDays !== "number" ? ["dueDays", t("ack.enterDueWindow")]
        : dueMode === "date" && (dueDateRejected || !dueOn) ? ["dueOn", t("ack.chooseDueDate")]
          : parsedRenewal === "invalid" ? ["renewal", t("ack.enterRenewal")] : null, isOpen);
  return (
    <>
    <FormDrawer
      title={t("ack.assignPolicy")}
      subtitle={t("ack.distributesRevision", { revision: formatInlineCount(inForceRevision.revision), policy: policy.title })}
      size="wide"
      isOpen={isOpen && !creatingGroup}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("ack.assignPolicy")}
      isSubmitting={submitting}
      isSubmitDisabled={overviewLoading || Boolean(loadError)}
      onMissing={showMissing}
      isDirty={dirty}
      error={submitError || loadError || undefined}
    >
      <FormSection title={t("panelSections.audience")}>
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
        onNewGroup={() => setCreatingGroup(true)}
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
      <MissingNote status={missingStatus("audience")} />
      </FormSection>

      <FormSection title={t("panelSections.schedule")}>
      <RadioList
        label={t("ack.dueDate")}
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
          label={t("ack.daysAfterIssue")}
          description={t("ack.futureJoiners")}
          align="first-line"
        />
        <RadioListItem
          value="date"
          label={t("ack.specificDate")}
          description={t("ack.fixedDate")}
          align="first-line"
        />
      </RadioList>

      {dueMode === "days" ? (
        <TextInput
          label={t("ack.dueWindow")}
          labelTooltip={t("ack.dueWindowDescription")}
          inputMode="numeric"
          value={dueDaysText}
          isDisabled={submitting || overviewLoading}
          onChange={(value) => {
            setDueDaysText(value);
            setDirty(true);
          }}
          status={missingStatus("dueDays") ?? (parsedDueDays === "invalid"
              ? { type: "error", message: t("ack.positiveInteger") }
              : undefined)}
        />
      ) : (
        <DateField
          label={t("ack.dueDateUtc")} status={missingStatus("dueOn")}
          labelTooltip={t("ack.overdueHint")}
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
        label={t("ack.renewalInterval")}
        isOptional
        labelTooltip={t("ack.renewalIntervalDescription")}
        inputMode="numeric"
        placeholder={t("ack.noRenewal")}
        value={renewalText}
        isDisabled={submitting || overviewLoading}
        onChange={(value) => {
          setRenewalText(value);
          setDirty(true);
        }}
        status={missingStatus("renewal") ?? (parsedRenewal === "invalid"
            ? { type: "error", message: t("ack.optionalPositiveInteger") }
            : undefined)}
      />

      <CheckboxInput
        label={t("ack.saveDefaults")}
        description={t("ack.reuseDefaults")}
        value={saveAsDefaults}
        isDisabled={submitting || overviewLoading}
        onChange={(checked) => {
          setSaveAsDefaults(checked);
          setDirty(true);
        }}
      />
      </FormSection>
    </FormDrawer>
    <OverlayPresence value={isOpen && creatingGroup}>
      <NewAudienceGroupDrawer
        access={access}
        cancelIsBack
        isParentDirty={dirty}
        onClose={() => setCreatingGroup(false)}
        onCreated={(group) => {
          groupsPicker.add(group);
          setSelectedGroupIds((current) => [...current, group.id]);
          setDirty(true);
          setCreatingGroup(false);
        }}
        onScopeError={onScopeError}
        onLeave={onClose}
      />
    </OverlayPresence>
    </>
  );
}
