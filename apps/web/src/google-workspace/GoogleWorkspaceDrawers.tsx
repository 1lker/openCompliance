import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { DIFFERENCE_LABELS, administratorRoles } from "./roster";
import type { GoogleRosterDecision, GoogleRosterDifferenceView } from "./types";

/** The reason limit the server applies to roster decisions, as for every follow-up text. */
export const REASON_LIMIT = 2000;

function FormShell({
  isOpen,
  title,
  subtitle,
  submitLabel,
  busy,
  error,
  disabledReason,
  dirty,
  onSubmit,
  onClose,
  children,
}: {
  isOpen: boolean;
  title: string;
  subtitle: string;
  submitLabel: string;
  busy: boolean;
  error: string;
  disabledReason?: string;
  dirty: boolean;
  onSubmit: () => void;
  onClose: () => void;
  children: ReactNode;
}) {
  const [discarding, setDiscarding] = useState(false);

  useEffect(() => {
    if (!isOpen) setDiscarding(false);
  }, [isOpen]);

  const close = () => {
    if (busy) return;
    if (dirty) setDiscarding(true);
    else onClose();
  };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!busy) onSubmit();
  }

  return (
    <>
      <Drawer
        isOpen={isOpen}
        label={title}
        purpose="form"
        experimental={{ isFullWidthOnMobile: true }}
        onOpenChange={(open) => {
          if (!open) close();
        }}
      >
        <form noValidate onSubmit={submit} className="gws-drawer-form">
          <Layout
            header={<DrawerHeader title={title} subtitle={subtitle} hasDivider onOpenChange={busy ? undefined : close} />}
            content={
              <LayoutContent>
                <FormLayout defaultOptionality="required">
                  {error && <Banner status="error" role="alert" title={error} />}
                  {children}
                </FormLayout>
              </LayoutContent>
            }
            footer={
              <LayoutFooter hasDivider>
                <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                  {disabledReason && <Text type="supporting">{disabledReason}</Text>}
                  <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
                  <Button
                    type="submit"
                    label={submitLabel}
                    variant="primary"
                    isLoading={busy}
                    isDisabled={busy || disabledReason !== undefined}
                  />
                </HStack>
              </LayoutFooter>
            }
          />
        </form>
      </Drawer>
      {discarding && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => {
            if (!open) setDiscarding(false);
          }}
          title="Discard changes?"
          description={`What you entered in ${title} will be lost.`}
          actionLabel="Discard changes"
          cancelLabel="Keep editing"
          onAction={() => {
            setDiscarding(false);
            onClose();
          }}
        />
      )}
    </>
  );
}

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
    <FormShell
      isOpen={isOpen}
      title={reconnecting ? "Reconnect Google Workspace" : "Connect Google Workspace"}
      subtitle="Google asks you to approve read-only access, then the first collection runs."
      submitLabel="Continue to Google"
      busy={busy}
      error={error}
      dirty={false}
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
        <List density="compact" edge="flush">
          {scopes.map((scope) => (
            <ListItem key={scope} label={<Code>{scope}</Code>} />
          ))}
        </List>
      </VStack>
    </FormShell>
  );
}

const DECISION_RULE = "Choose accept or exclude.";
const REASON_RULE = "Enter why, as Activity will record it.";

/** Accepts a roster difference or excludes the account from the checked population, with a reason. */
export function RosterDecisionDrawer({
  difference,
  busy,
  error,
  onSave,
  onClose,
}: {
  difference: GoogleRosterDifferenceView | null;
  busy: boolean;
  error: string;
  onSave: (decision: GoogleRosterDecision, reason: string) => void;
  onClose: () => void;
}) {
  const [decision, setDecision] = useState<GoogleRosterDecision | "">("");
  const [reason, setReason] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"decision" | "reason"> | null>(null);
  const userId = difference?.userId;

  useEffect(() => {
    setDecision("");
    setReason("");
    setProblem(null);
  }, [userId]);

  const removed = difference?.kind === "removed";
  const acceptLabel = removed ? "Remove from the roster" : "Add to the roster";
  const acceptDescription = removed
    ? "This account no longer holds an administrator role. Later collections stop checking it."
    : "Later collections check this administrator's 2-Step Verification.";

  function save() {
    if (decision === "") {
      setProblem({ field: "decision", message: DECISION_RULE });
      return;
    }
    if (reason.trim() === "") {
      setProblem({ field: "reason", message: REASON_RULE });
      return;
    }
    setProblem(null);
    onSave(decision, reason.trim());
  }

  return (
    <FormShell
      isOpen={difference !== null}
      title="Review administrator difference"
      subtitle="Saves a roster decision and records it in Activity."
      submitLabel="Save decision"
      busy={busy}
      error={error}
      dirty={decision !== "" || reason !== ""}
      onSubmit={save}
      onClose={onClose}
    >
      {difference && (
        <VStack gap={1}>
          <Identifier value={difference.userId} label="Google user ID" />
          <Text as="p" type="supporting" color="secondary">
            {DIFFERENCE_LABELS[difference.kind]}
            {difference.administrator ? ` · ${administratorRoles(difference.administrator)}` : ""}
          </Text>
        </VStack>
      )}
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
          description="The account stays listed as excluded with your reason, and coverage no longer waits for it."
        />
      </RadioList>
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
    </FormShell>
  );
}
