import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useState } from "react";
import { DateText } from "../ui/DateText";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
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

/** The reason limit the server applies to roster decisions, as for every follow-up text. */
export const REASON_LIMIT = 2000;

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
  return (
    <FormDrawer
      isOpen={isOpen}
      title={reconnecting ? "Reconnect Google Workspace" : "Connect Google Workspace"}
      subtitle="Google asks you to approve read-only access, then the first collection runs."
      submitLabel="Continue to Google"
      isSubmitting={busy}
      isDirty={false}
      error={error || undefined}
      onSubmit={onContinue}
      onClose={onClose}
    >
      <VStack gap={2}>
        <Text as="p">
          {unattended
            ? "Open Compliance keeps an encrypted refresh token from this approval so scheduled collections run without a browser. The token is never shown, logged or exported. Disconnecting revokes it at Google and deletes it."
            : "Scheduled collection is not set up on this server, so this approval is used for this collection only and Open Compliance keeps no token."}
        </Text>
        <Text as="p" color="secondary">
          Sign in with a Google Workspace administrator account. Google shows these read-only permissions:
        </Text>
        <div tabIndex={0} role="region" aria-label="Read-only permissions">
          <GoogleScopeList scopes={scopes} />
        </div>
      </VStack>
    </FormDrawer>
  );
}

const DECISION_RULE = "Choose accept or exclude.";
const REASON_RULE = "Enter why, as Activity will record it.";

/** Every decision kept for the account, newest first: what was decided, why, who decided and when. */
function EarlierDecisions({ decisions }: { decisions: readonly GoogleRosterDecisionEntry[] }) {
  const headingId = useId();
  if (decisions.length === 0) return null;
  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={3} id={headingId}>
        Earlier decisions
      </Heading>
      <List hasDividers aria-labelledby={headingId}>
        {decisions.map((record) => (
          <ListItem
            key={`${record.decidedAt}-${record.decision}`}
            label={RECORDED_DECISION_LABELS[record.decision]}
            description={(
              <VStack gap={1}>
                <Text as="span">{record.reason}</Text>
                <Person person={record.decidedBy} secondary={<DateText value={record.decidedAt} withTime />} />
              </VStack>
            )}
          />
        ))}
      </List>
    </VStack>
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
  const acceptLabel = removed ? "Remove from the roster" : "Add to the roster";
  const acceptDescription = removed
    ? "This account no longer holds an administrator role. It stays listed as removed with your reason."
    : "Later collections check this administrator's 2-Step Verification.";
  const chosen = returning ? "accept" : decision;

  function save() {
    if (chosen === "") {
      setProblem({ field: "decision", message: DECISION_RULE });
      return;
    }
    if (reason.trim() === "") {
      setProblem({ field: "reason", message: REASON_RULE });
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
      title={returning ? "Return to roster" : "Review administrator difference"}
      subtitle={returning
        ? "Later collections check this administrator again. The decision is kept and recorded in Activity."
        : "Saves a roster decision, keeps it and records it in Activity."}
      submitLabel={returning ? "Return to roster" : "Save decision"}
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
        <Text as="p" type="supporting" color="secondary">
          {differenceDescription(difference)}
        </Text>
      )}
      {!returning && (
        <RadioList
          label="Decision"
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
            label="Exclude from the checked population"
            description="The account stays listed as excluded with your reason. If it gains another administrator role, it is a difference again."
          />
        </RadioList>
      )}
      <TextArea
        label="Reason"
        value={reason}
        onChange={(value) => {
          setReason(value);
          setProblem(null);
        }}
        rows={3}
        maxLength={REASON_LIMIT}
        isDisabled={busy}
        status={fieldStatus(problem, "reason")}
      />
      {account && <EarlierDecisions decisions={account.decisions} />}
    </FormDrawer>
  );
}
