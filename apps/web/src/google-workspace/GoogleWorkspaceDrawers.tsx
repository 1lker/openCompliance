import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useId, useState } from "react";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
import { ContentStack, Region, Rows, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import GoogleAccountName from "./GoogleAccountName";
import GoogleScopeList from "./GoogleScopeList";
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
  busy,
  error,
  onContinue,
  onClose,
}: {
  isOpen: boolean;
  unattended: boolean;
  reconnecting: boolean;
  scopes: readonly string[];
  busy: boolean;
  error: string;
  onContinue: () => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <FormDrawer
      isOpen={isOpen}
      title={reconnecting ? tProvider("providers.googleWorkspace.reconnectGoogleWorkspace") : tProvider("providers.googleWorkspace.connectGoogleWorkspace")}
      subtitle={tProvider("providers.googleWorkspace.googleAsksYouToApproveReadOnlyAccess")}
      size="wide"
      submitLabel={tProvider("providers.googleWorkspace.continueToGoogle")}
      isSubmitting={busy}
      isDirty={false}
      error={error || undefined}
      onSubmit={onContinue}
      onClose={onClose}
    >
      <ContentStack>
        <Text as="p">
          {unattended
            ? tProvider("providers.googleWorkspace.openComplianceKeepsAnEncryptedRefreshTokenFrom2")
            : tProvider("providers.googleWorkspace.scheduledCollectionIsNotSetUpOnThis")}
        </Text>
        <Text as="p" color="secondary">
          {tProvider("providers.googleWorkspace.signInWithAGoogleWorkspaceAdministratorAccount")}
        </Text>
        <ContentStack as="section" role="region" tabIndex={0} aria-label={tProvider("providers.common.readOnlyPermissions")}>
          <GoogleScopeList scopes={scopes} />
        </ContentStack>
      </ContentStack>
    </FormDrawer>
  );
}

const decisionRuleText = () => connectorText("providers.googleWorkspace.chooseAcceptOrExclude");
const reasonRuleText = () => connectorText("providers.googleWorkspace.enterWhyAsActivityWillRecordIt");

/** Every decision kept for the account, newest first: what was decided, why, who decided and when. */
function EarlierDecisions({ decisions }: { decisions: readonly GoogleRosterDecisionEntry[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const headingId = useId();
  if (decisions.length === 0) return null;
  return (
    <Region level={3} title={tProvider("providers.googleWorkspace.earlierDecisions")} headingId={headingId}>
      <Rows aria-labelledby={headingId}>
        {decisions.map((record) => (
          <ListItem
            key={`${record.decidedAt}-${record.decision}`}
            label={RECORDED_DECISION_LABELS[record.decision]}
            description={(
              <TightStack>
                <Text as="span">{record.reason}</Text>
                <Person person={record.decidedBy} secondary={<DateText value={record.decidedAt} withTime />} />
              </TightStack>
            )}
          />
        ))}
      </Rows>
    </Region>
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
  const acceptLabel = removed ? tProvider("providers.googleWorkspace.removeFromTheRoster2") : tProvider("providers.googleWorkspace.addToTheRoster");
  const acceptDescription = removed
    ? tProvider("providers.googleWorkspace.thisAccountNoLongerHoldsAnAdministratorRole")
    : tProvider("providers.googleWorkspace.laterCollectionsCheckThisAdministratorS2Step");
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
      title={returning ? tProvider("providers.googleWorkspace.returnToRoster") : tProvider("providers.googleWorkspace.reviewAdministratorDifference")}
      subtitle={returning
        ? tProvider("providers.googleWorkspace.laterCollectionsCheckThisAdministratorAgainTheDecision")
        : tProvider("providers.googleWorkspace.savesARosterDecisionKeepsItAndRecords")}
      size="wide"
      submitLabel={returning ? tProvider("providers.googleWorkspace.returnToRoster") : tProvider("providers.common.saveDecision")}
      isSubmitting={busy}
      error={error || undefined}
      isDirty={decision !== "" || reason !== ""}
      onSubmit={save}
      onClose={onClose}
    >
      {account && (
        <GoogleAccountName
          userId={account.userId}
          email={account.email}
          name={account.name}
          supporting={(
            <Text as="p" type="supporting" color="secondary">
              {summary.filter(Boolean).join(" · ")}
            </Text>
          )}
        />
      )}
      {difference && (
        <Text as="p" color="secondary">
          {differenceDescription(difference)}
        </Text>
      )}
      {!returning && (
        <RadioList
          label={tProvider("providers.common.decision")}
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
            label={tProvider("providers.googleWorkspace.excludeFromTheCheckedPopulation")}
            description={tProvider("providers.googleWorkspace.theAccountStaysListedAsExcludedWithYour")}
          />
        </RadioList>
      )}
      <TextArea
        label={tProvider("providers.common.reason")}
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
      {account && <EarlierDecisions decisions={account.decisions} />}
    </FormDrawer>
  );
}
