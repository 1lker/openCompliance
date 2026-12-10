import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useState } from "react";
import { codePointLength, trimProgramText } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { ContentStack, PageFailure, Rows } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ScopeDay } from "./ScopeStatus";
import { isScopeDay, type ScopeOpenWork, type ScopeRegisterEntry } from "./transport";

/**
 * Confirmation for retiring an entry. Names the entry, the effective day, what stops and what is kept,
 * lists open evidence requests read-only, and records the one required reason. It stays mounted while closed so
 * the dialog, not its header, places initial focus on Cancel when it opens.
 */
export default function RetireScopeDialog({ isOpen, entry, openWork, busy, error, onRetryOpenWork, confirm, close }: {
  isOpen: boolean;
  entry: ScopeRegisterEntry;
  openWork: ScopeOpenWork | "loading" | "error";
  busy: boolean;
  error: string;
  onRetryOpenWork: () => void;
  confirm: (input: { retiredOn: string; reason: string }) => void;
  close: () => void;
}) {
  const [retiredOn, setRetiredOn] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);
  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setRetiredOn("");
      setReason("");
      setSubmitted(false);
    }
  }
  const trimmed = trimProgramText(reason);
  const dayError = !isScopeDay(retiredOn) ? "Choose the first day out of scope."
    : retiredOn < entry.inScopeFrom ? "Choose a day on or after the day the entry entered scope." : "";
  const reasonError = trimmed === "" ? "Enter the reason for retiring this entry." : codePointLength(trimmed) > TEXT_MAX ? "Use up to 2,000 characters." : "";

  function submit() {
    setSubmitted(true);
    if (!busy && !dayError && !reasonError) confirm({ retiredOn, reason: trimmed });
  }

  return (
    <FormDialog
      isOpen={isOpen}
      onClose={close}
      title={`Retire ${entry.name}?`}
      onSubmit={submit}
      isSubmitting={busy}
      error={error || undefined}
      useFormLayout={false}
      footer={(
        <>
          <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={close} data-autofocus />
          <Button type="submit" label="Retire entry" variant="destructive" isLoading={busy} isDisabled={busy} />
        </>
      )}
    >
      <Text as="p">
        From the chosen day, {entry.name} is no longer in program scope: it leaves the active register, cannot be
        assigned to controls or risks, and its scoped readiness is no longer asked for. Its in-scope period,
        assignments and collected evidence stay recorded, so earlier periods still show it in scope.
      </Text>
      <FormLayout defaultOptionality="required">
        <DateField label="First day out of scope (UTC)" presentation="native" isRequired isDisabled={busy}
          value={(retiredOn || undefined) as DateInputProps["value"]} onChange={(value) => setRetiredOn(value ?? "")}
          description={`UTC, first excluded day. A future day takes effect on that day. In scope since ${formatDate(entry.inScopeFrom)}.`}
          status={submitted && dayError ? { type: "error", message: dayError } : undefined} />
        <TextArea label="Reason" value={reason} onChange={setReason} isRequired isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
      </FormLayout>
      <ContentStack as="section" aria-labelledby="retire-scope-open-work-heading">
        <Heading level={3} id="retire-scope-open-work-heading">Open evidence requests on assigned controls</Heading>
        {openWork === "loading" && <RegionSkeleton label="Loading open evidence requests" rows={2} />}
        {openWork === "error" && (
          <PageFailure
            kind="load"
            title="Could not load open evidence requests."
            action={(
              <Button
                type="button"
                label="Retry"
                variant="secondary"
                isDisabled={busy}
                onClick={onRetryOpenWork}
              />
            )}
          />
        )}
        {typeof openWork === "object" && (openWork.total === 0
          ? <Text color="secondary">None. Nothing else needs closing.</Text>
          : (
            <>
              <Text color="secondary">
                {openWork.total} open {openWork.total === 1 ? "request stays" : "requests stay"} open. Close or keep
                {openWork.total === 1 ? " it" : " them"} from the control.
              </Text>
              <Rows aria-label="Open evidence requests">
                {openWork.requests.map((request) => (
                  <ListItem key={request.id} label={request.controlTitle}
                    description={<>Due <ScopeDay value={request.dueOn} /> · {request.prompt}</>} />
                ))}
              </Rows>
            </>
          ))}
      </ContentStack>
    </FormDialog>
  );
}
