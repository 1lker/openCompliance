import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useState } from "react";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
import { ContentStack, Timeline, TimelineEntry, type TimelineEntryProps } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import GoogleAccountName from "./GoogleAccountName";
import GoogleScopeList from "./GoogleScopeList";
import { GOOGLE_AUDIT_REPORTS_READ_SCOPE } from "./transport";
import {
  DIFFERENCE_LABELS,
  ENTRY_STATE_LABELS,
  RECORDED_DECISION_LABELS,
  administratorRoles,
  differenceDescription,
} from "./roster";
import type {
  GoogleRosterDecision,
  GoogleRosterDecisionEntry,
  GoogleRosterDifferenceView,
  GoogleRosterEntry,
} from "./types";

/** What consent asks Google for and what Open Compliance keeps, before the operator leaves for Google. */
export function ConsentDrawer({
  isOpen,
  unattended,
  reconnecting,
  scopes,
  suggestVendors,
  busy,
  error,
  onSuggestVendors,
  onContinue,
  onClose,
}: {
  isOpen: boolean;
  unattended: boolean;
  reconnecting: boolean;
  scopes: readonly string[];
  /** Whether to also ask for the optional permission that lists the apps people sign in to with Google. */
  suggestVendors: boolean;
  busy: boolean;
  error: string;
  onSuggestVendors: (suggestVendors: boolean) => void;
  onContinue: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <FormDrawer
      isOpen={isOpen}
      title={reconnecting ? t("providers.googleWorkspace.reconnectGoogleWorkspace") : t("providers.googleWorkspace.connectGoogleWorkspace")}
      size="wide"
      submitLabel={t("providers.googleWorkspace.continueToGoogle")}
      isSubmitting={busy}
      isDirty={false}
      error={error || undefined}
      onSubmit={onContinue}
      onClose={onClose}
    >
      <FormSection title={t("providers.common.access")}>
        <Text as="p">
          {unattended
            ? t("providers.googleWorkspace.openComplianceKeepsAnEncryptedRefreshTokenFrom2")
            : t("providers.googleWorkspace.scheduledCollectionIsNotSetUpOnThis")}
        </Text>
        <Text as="p" color="secondary">
          {t("providers.googleWorkspace.signInWithAGoogleWorkspaceAdministratorAccount")}
        </Text>
        <ContentStack as="section" role="region" tabIndex={0} aria-label={t("providers.common.readOnlyPermissions")}>
          <GoogleScopeList scopes={suggestVendors ? [...scopes, GOOGLE_AUDIT_REPORTS_READ_SCOPE] : scopes} />
        </ContentStack>
      </FormSection>
      <FormSection title={t("providers.googleWorkspace.vendorSuggestions")}>
        <CheckboxInput
          label={t("providers.googleWorkspace.suggestVendors")}
          description={t("providers.googleWorkspace.suggestVendorsHint")}
          value={suggestVendors}
          isDisabled={busy}
          onChange={onSuggestVendors}
        />
      </FormSection>
    </FormDrawer>
  );
}

const decisionRuleText = () => connectorText("providers.googleWorkspace.chooseAcceptOrExclude");
const reasonRuleText = () => connectorText("providers.googleWorkspace.enterWhyAsActivityWillRecordIt");

const DECISION_ICONS: Record<GoogleRosterDecisionEntry["decision"], TimelineEntryProps["icon"]> = {
  added: "oc:add",
  removed: "oc:dismissed",
  excluded: "oc:retired",
  returned: "oc:withdrawn",
};

/** Every decision kept for the account, newest first: what was decided, why, who decided and when. */
function EarlierDecisions({ decisions }: { decisions: readonly GoogleRosterDecisionEntry[] }) {
  const { t } = useTranslation("evidence-connectors");
  if (decisions.length === 0) return null;
  return (
    <FormSection title={t("providers.googleWorkspace.earlierDecisions")}>
      <Timeline aria-label={t("providers.googleWorkspace.earlierDecisions")}>
        {decisions.map((record) => (
          <TimelineEntry
            key={`${record.decidedAt}-${record.decision}`}
            icon={DECISION_ICONS[record.decision]}
            title={RECORDED_DECISION_LABELS[record.decision]}
            at={<DateText value={record.decidedAt} withTime />}
            by={[<Person key="by" person={record.decidedBy} inline />]}
          >
            <Text as="p">{record.reason}</Text>
          </TimelineEntry>
        ))}
      </Timeline>
    </FormSection>
  );
}

/** What the decision drawer settles: an open difference, or an excluded account to return to the roster. */
export type RosterDecisionTarget =
  | { kind: "difference"; difference: GoogleRosterDifferenceView }
  | { kind: "excluded"; entry: GoogleRosterEntry };

/**
 * Accepts a roster difference or excludes the account from the checked population, or returns an
 * excluded account to the roster, always with a reason.
 */
export function RosterDecisionDrawer({
  target,
  busy,
  error,
  onSave,
  onClose,
}: {
  target: RosterDecisionTarget | null;
  busy: boolean;
  error: string;
  onSave: (decision: GoogleRosterDecision, reason: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const returning = target?.kind === "excluded";
  const [decision, setDecision] = useState<GoogleRosterDecision | "">("");
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"decision" | "reason"> | null>(null);
  const account = target?.kind === "difference" ? target.difference : target?.entry;
  const userId = account?.userId;

  useEffect(() => {
    setDecision("");
    setReason("");
    setProblem(null);
  }, [userId, returning]);

  const difference = target?.kind === "difference" ? target.difference : null;
  const removed = difference?.kind === "removed";
  const acceptLabel = removed ? t("providers.googleWorkspace.removeFromTheRoster2") : t("providers.googleWorkspace.addToTheRoster");
  const acceptDescription = removed
    ? t("providers.googleWorkspace.thisAccountNoLongerHoldsAnAdministratorRole")
    : t("providers.googleWorkspace.laterCollectionsCheckThisAdministratorS2Step");
  const chosen = returning ? "accept" : decision;

  function save() {
    if (chosen === "") {
      setProblem({ field: "decision", message: decisionRuleText() });
      return;
    }
    if (reason.trim() === "") {
      setProblem({ field: "reason", message: reasonRuleText() });
      return;
    }
    setProblem(null);
    onSave(chosen, reason.trim());
  }

  const summary = difference
    ? [DIFFERENCE_LABELS[difference.kind], difference.administrator ? administratorRoles(difference.administrator) : null]
    : target?.kind === "excluded"
      ? [ENTRY_STATE_LABELS.excluded, target.entry.reason]
      : [];

  return (
    <FormDrawer
      isOpen={target !== null}
      title={returning ? t("providers.googleWorkspace.returnToRoster") : t("providers.googleWorkspace.reviewAdministratorDifference")}
      size="wide"
      submitLabel={returning ? t("providers.googleWorkspace.returnToRoster") : t("providers.common.saveDecision")}
      isSubmitting={busy}
      error={error || undefined}
      isDirty={decision !== "" || reason !== ""}
      onSubmit={save}
      onClose={onClose}
    >
      {account && (
        <FormSection title={t("providers.common.account")}>
        <GoogleAccountName
          showsId
          userId={account.userId}
          email={account.email}
          name={account.name}
          supporting={(
            <Text as="p" type="supporting" color="secondary">
              {summary.filter(Boolean).join(" · ")}
            </Text>
          )}
        />
      {difference && (
        <Text as="p" color="secondary">
          {differenceDescription(difference)}
        </Text>
      )}
        </FormSection>
      )}
      <FormSection title={t("providers.common.decision")}
        description={returning
          ? t("providers.googleWorkspace.laterCollectionsCheckThisAdministratorAgainTheDecision")
          : undefined}>
      {!returning && (
        <RadioList
          label={t("providers.common.decision")}
          value={decision}
          isDisabled={busy}
          status={fieldStatus(problem, "decision")}
          onChange={(value) => {
            setDecision(value as GoogleRosterDecision);
            setProblem(null);
          }}
        >
          <RadioListItem value="accept" label={acceptLabel} description={acceptDescription} />
          <RadioListItem
            value="exclude"
            label={t("providers.googleWorkspace.excludeFromTheCheckedPopulation")}
            description={t("providers.googleWorkspace.theAccountStaysListedAsExcludedWithYour")}
          />
        </RadioList>
      )}
      <TextArea
        label={t("providers.common.reason")}
        value={reason}
        onChange={(value) => {
          setReason(value);
          setProblem(null);
        }}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={fieldStatus(problem, "reason")}
      />
      </FormSection>
      {account && <EarlierDecisions decisions={account.decisions} />}
    </FormDrawer>
  );
}
