import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DateText } from "../DateText";
import { DateTimeField, emptyDateTimeDraft, type UtcDateTimeDraft } from "../DateTimeField";
import { OneTimeValueField } from "../OneTimeValueField";
import { Person, type PersonRecord } from "../Person";
import { FormErrorSummary } from "../forms/FormErrorSummary";
import { Facts } from "../layout/Facts";
import { Mark } from "../marks/Mark";
import { ConfirmDialog, FormDialog, InfoDialog, ReasonDialog } from "../overlay/Dialogs";
import { FormDrawer } from "../overlay/FormDrawer";
import { InfoDrawer } from "../overlay/InfoDrawer";
import { PersonPicker, type PickerPerson } from "../pickers/PersonPicker";
import { CheckResultBadge } from "../status/CheckResultBadge";
import { Group, Specimen } from "./catalogue";

/** Synthetic members of the example workspace. */
const people: PickerPerson[] = [
  { memberId: "priya-shah", displayName: "Priya Shah", detail: "Operator" },
  { memberId: "daniel-okafor", displayName: "Daniel Okafor", detail: "Reviewer" },
  { memberId: "maria-gonzalez", displayName: "Maria Gonzalez", detail: "Operator", disabledReason: "Already the owner" },
];

const priya: PersonRecord = { id: "mem_4k2p9", displayName: "Priya Shah", active: true };

/** Fields, pickers and the error summary a form opens with. */
export function FormGroups() {
  const [title, setTitle] = useState("Backups are restored and tested");
  const [notes, setNotes] = useState("");
  const [starts, setStarts] = useState<UtcDateTimeDraft>(emptyDateTimeDraft);
  const [badTime, setBadTime] = useState<UtcDateTimeDraft>({ date: "2026-12-03", time: "25:00" });
  const [owner, setOwner] = useState("");
  return (
    <>
      <Group id="gallery-fields" title="Fields">
        <Specimen id="field-text" label="Text, filled">
          <TextInput label="Control title" value={title} onChange={setTitle} />
        </Specimen>
        <Specimen id="field-text-error" label="Text, with an error">
          <TextInput label="Control code" value="" onChange={() => undefined} status={{ type: "error", message: "Enter the control's code." }} />
        </Specimen>
        <Specimen id="field-text-area" label="Long text, optional">
          <TextArea label="Notes" isOptional value={notes} onChange={setNotes} />
        </Specimen>
        <Specimen id="field-date-time" label="Date and time in UTC">
          <DateTimeField label="Window starts" value={starts} onChange={setStarts} isOptional />
        </Specimen>
        <Specimen id="field-date-time-error" label="Date and time, wrong time">
          <DateTimeField
            label="Window ends"
            value={badTime}
            onChange={setBadTime}
            error={{ part: "time", message: "Enter a 24-hour UTC time (HH:MM) for window ends." }}
          />
        </Specimen>
        <Specimen id="field-one-time" label="One-time value with copy">
          <OneTimeValueField
            value="ocx_example_7Qm2v9Lk4Rt8Wd1Zp6Ns3Hy5"
            label="New API token"
            copyLabel="Copy token"
            copiedAnnouncement="Token copied"
            copyFailedMessage="Could not copy. Select the token and copy it yourself."
          />
        </Specimen>
      </Group>

      <Group id="gallery-pickers" title="Pickers">
        <Specimen id="picker-person" label="Person, from a list">
          <PersonPicker label="Owner" people={people} value={owner} onChange={setOwner} />
        </Specimen>
        <Specimen id="picker-person-disabled" label="Person, disabled">
          <PersonPicker label="Reviewer" people={people} value="daniel-okafor" onChange={() => undefined} isDisabled />
        </Specimen>
      </Group>

      <Group id="gallery-form-errors" title="Form errors">
        <Specimen id="form-error-summary" label="Summary above a form">
          <FormErrorSummary
            items={[
              { key: "code", label: "Control code", message: "Enter the control's code.", focus: () => undefined },
              { key: "owner", label: "Owner", message: "Choose an owner.", focus: () => undefined },
            ]}
          />
        </Specimen>
      </Group>
    </>
  );
}

type Open = "form" | "confirm" | "reason" | "info" | "form-drawer" | "info-drawer" | null;

/** Every dialog and drawer, each behind the button that opens it. */
export function OverlayGroups() {
  const [open, setOpen] = useState<Open>(null);
  const [reason, setReason] = useState("");
  const [name, setName] = useState("");
  const close = () => setOpen(null);
  return (
    <>
      <Group id="gallery-dialogs" title="Dialogs">
        <Specimen id="dialog-form" label="Form dialog">
          <Button label="New risk" variant="secondary" onClick={() => setOpen("form")} />
        </Specimen>
        <Specimen id="dialog-confirm" label="Confirm, destructive">
          <Button label="Delete token" variant="secondary" onClick={() => setOpen("confirm")} />
        </Specimen>
        <Specimen id="dialog-reason" label="Decision with a reason">
          <Button label="Reject exception" variant="secondary" onClick={() => setOpen("reason")} />
        </Specimen>
        <Specimen id="dialog-info" label="Read-only">
          <Button label="About this workspace" variant="secondary" onClick={() => setOpen("info")} />
        </Specimen>
      </Group>

      <Group id="gallery-drawers" title="Drawers">
        <Specimen id="drawer-form" label="Form drawer">
          <Button label="Edit vendor" variant="secondary" onClick={() => setOpen("form-drawer")} />
        </Specimen>
        <Specimen id="drawer-info" label="Read-only side panel">
          <Button label="Inspect check" variant="secondary" onClick={() => setOpen("info-drawer")} />
        </Specimen>
      </Group>

      <FormDialog title="New risk" isOpen={open === "form"} onClose={close} onSubmit={close} submitLabel="Create risk">
        <TextInput label="Title" value={name} onChange={setName} />
        <TextArea label="Description" isOptional value="" onChange={() => undefined} />
      </FormDialog>
      <ConfirmDialog
        isOpen={open === "confirm"}
        onClose={close}
        onConfirm={close}
        title="Delete this token?"
        description="Uploads that use it stop working at once. Evidence it uploaded stays."
        actionLabel="Delete token"
        actionVariant="destructive"
      />
      <ReasonDialog
        isOpen={open === "reason"}
        onClose={close}
        onSubmit={close}
        title="Reject exception"
        reasonLabel="Reason"
        reasonValue={reason}
        onReasonChange={setReason}
        actionLabel="Reject"
      />
      <InfoDialog isOpen={open === "info"} onClose={close} title="Northwind Labs">
        <Facts
          placement="stack"
          aria-label="Workspace facts"
          items={[
            { label: "Created", value: <DateText value="2026-06-01" /> },
            { label: "Owner", value: <Person person={priya} /> },
          ]}
        />
      </InfoDialog>
      <FormDrawer title="Edit vendor" isOpen={open === "form-drawer"} onClose={close} onSubmit={close} submitLabel="Save" isSubmitting={false} isDirty={false}>
        <TextInput label="Name" value="Acme Hosting" onChange={() => undefined} />
        <TextInput label="Website" value="https://acme.example" onChange={() => undefined} />
      </FormDrawer>
      <InfoDrawer
        title="Branch protection on the default branch"
        mark={{ kind: "connector", id: "github" }}
        isOpen={open === "info-drawer"}
        onClose={close}
      >
        <Facts
          placement="peek"
          aria-label="Check facts"
          items={[
            { label: "Result", value: <CheckResultBadge result="failed" /> },
            { label: "Last run", value: <DateText value="2026-12-03T09:00:00Z" withTime /> },
          ]}
        />
      </InfoDrawer>
    </>
  );
}

/** Framework and connector marks at both sizes. */
export function MarksGroup() {
  return (
    <Group id="gallery-marks" title="Marks">
      <Specimen id="mark-framework" label="Framework, publisher's file">
        <Mark kind="framework" id="iso-iec-27001"><Text>ISO/IEC 27001</Text></Mark>
      </Specimen>
      <Specimen id="mark-framework-soc2" label="Framework, large">
        <Mark kind="framework" id="aicpa-soc2-security" size="lg"><Text>SOC 2 Security</Text></Mark>
      </Specimen>
      <Specimen id="mark-connector" label="Connector">
        <HStack gap={4} wrap="wrap">
          <Mark kind="connector" id="github"><Text>GitHub</Text></Mark>
          <Mark kind="connector" id="aws"><Text>AWS</Text></Mark>
          <Mark kind="connector" id="slack"><Text>Slack</Text></Mark>
        </HStack>
      </Specimen>
      <Specimen id="mark-unknown" label="An id the manifest does not list">
        <Mark kind="framework" id="internal-policy-set"><Text>Internal policy set</Text></Mark>
      </Specimen>
    </Group>
  );
}
