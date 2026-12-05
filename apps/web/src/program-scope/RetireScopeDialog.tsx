import { Banner } from "@astryxdesign/core/Banner";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type FormEvent } from "react";
import { formatDate } from "../ui/format";
import { ScopeDay } from "./ScopeStatus";
import { isScopeDay, trimProgramText, type ScopeRegisterEntry, type ScopeOpenWork } from "./transport";


/**
 * Confirmation for retiring an entry. Names the entry, the effective day, what stops and what is kept,
 * lists open evidence requests read-only, and records the one required reason. It stays mounted while closed so
 * the dialog, not its header, places initial focus on Cancel when it opens.
 */
export default function RetireScopeDialog({ isOpen, entry, openWork, busy, error, confirm, close }: {
  isOpen: boolean;
  entry: ScopeRegisterEntry;
  openWork: ScopeOpenWork | "loading" | "error";
  busy: boolean;
  error: string;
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
  const reasonError = trimmed === "" ? "Enter the reason for retiring this entry." : [...trimmed].length > 2000 ? "Use up to 2,000 characters." : "";

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitted(true);
    if (!busy && !dayError && !reasonError) confirm({ retiredOn, reason: trimmed });
  }

  return (
    <Dialog isOpen={isOpen} onOpenChange={(open) => { if (!open && !busy) close(); }} purpose="form" width={560}>
      <form noValidate onSubmit={submit}>
        <Layout
          header={<DialogHeader title={`Retire ${entry.name}?`} />}
          content={(
            <LayoutContent>
              <VStack gap={4}>
                {error && <Banner status="error" role="alert" title={error} />}
                <Text as="p">
                  From the chosen day, {entry.name} is no longer in program scope: it leaves the active register, cannot be
                  assigned to controls or risks, and its scoped readiness is no longer asked for. Its in-scope period,
                  assignments and collected evidence stay recorded, so earlier periods still show it in scope.
                </Text>
                <FormLayout defaultOptionality="required">
                  <DateInput label="First day out of scope (UTC)" presentation="native" format={formatDate} isRequired isDisabled={busy}
                    value={(retiredOn || undefined) as ISODateString | undefined} onChange={(value) => setRetiredOn(value ?? "")}
                    description={retiredOn === entry.inScopeFrom
                      ? `UTC, first excluded day. Retiring on ${formatDate(entry.inScopeFrom)} leaves this period with no days in scope.`
                      : `UTC, first excluded day. A future day takes effect on that day. In scope since ${formatDate(entry.inScopeFrom)}.`}
                    status={submitted && dayError ? { type: "error", message: dayError } : undefined} />
                  <TextArea label="Reason" value={reason} onChange={setReason} isRequired isDisabled={busy}
                    status={submitted && reasonError ? { type: "error", message: reasonError } : undefined} />
                </FormLayout>
                <VStack gap={2}>
                  <Text type="label" weight="semibold">Open evidence requests on assigned controls</Text>
                  {openWork === "loading" && <Spinner label="Loading open evidence requests" />}
                  {openWork === "error" && <Text type="supporting">Open evidence requests are not available right now.</Text>}
                  {typeof openWork === "object" && (openWork.total === 0
                    ? <Text type="supporting">None. Nothing else needs closing.</Text>
                    : (
                      <>
                        <Text type="supporting">
                          {openWork.total} open {openWork.total === 1 ? "request stays" : "requests stay"} open. Close or keep
                          {openWork.total === 1 ? " it" : " them"} from the control.
                        </Text>
                        <List aria-label="Open evidence requests" hasDividers>
                          {openWork.requests.map((request) => (
                            <ListItem key={request.id} label={request.controlTitle}
                              description={<>Due <ScopeDay value={request.dueOn} /> · {request.prompt}</>} />
                          ))}
                        </List>
                      </>
                    ))}
                </VStack>
              </VStack>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter>
              <HStack gap={2} wrap="wrap" hAlign="end">
                <Button type="button" label="Cancel" variant="secondary" isDisabled={busy} onClick={close} data-autofocus />
                <Button type="submit" label="Retire entry" variant="destructive" isLoading={busy} isDisabled={busy} />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}
