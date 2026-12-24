import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DateField } from "../DateField";
import { DateText } from "../DateText";
import { DateTimeField, emptyDateTimeDraft, type UtcDateTimeDraft } from "../DateTimeField";
import { OneTimeValueField } from "../OneTimeValueField";
import { Person, type PersonRecord } from "../Person";
import { FormErrorSummary } from "../forms/FormErrorSummary";
import { FilesField } from "../forms/FilesField";
import { Facts } from "../layout/Facts";
import { ContentStack, FormRow } from "../layout/TextHelpers";
import { Mark } from "../marks/Mark";
import { ConfirmDialog, FormDialog, InfoDialog, ReasonDialog } from "../overlay/Dialogs";
import { FormDrawer } from "../overlay/FormDrawer";
import { InfoDrawer } from "../overlay/InfoDrawer";
import { PeekBlock } from "../overlay/PeekBlock";
import { PeekPanel } from "../overlay/PeekPanel";
import { RecordSections } from "../overlay/RecordSections";
import { useMissingInput } from "../forms/useMissingInput";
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

const scores = [1, 2, 3, 4, 5].map((score) => ({ value: String(score), label: `${score} ${["Rare", "Unlikely", "Possible", "Likely", "Almost certain"][score - 1]}` }));
const tags = ["Customer data", "Production", "Payments", "Internal"].map((tag) => ({ value: tag, label: tag }));

/** Fields, pickers and the error summary a form opens with. */
export function FormGroups() {
  const [title, setTitle] = useState("Backups are restored and tested");
  const [notes, setNotes] = useState("");
  const [starts, setStarts] = useState<UtcDateTimeDraft>(emptyDateTimeDraft);
  const [badTime, setBadTime] = useState<UtcDateTimeDraft>({ date: "2026-12-03", time: "25:00" });
  const [owner, setOwner] = useState("");
  const [likelihood, setLikelihood] = useState<string | null>("3");
  const [classification, setClassification] = useState<string[]>(["Customer data"]);
  const [decision, setDecision] = useState("approved");
  const [hosting, setHosting] = useState<string[]>(["aws"]);
  const [interval, setInterval] = useState<number | undefined>(12);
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

      <Group id="gallery-choices" title="Choices and numbers">
        <Specimen id="field-selector" label="One choice from a list">
          <Selector label="Likelihood" placeholder="Not set" options={scores} value={likelihood} onChange={setLikelihood} hasClear isOptional />
        </Specimen>
        <Specimen id="field-multi-selector" label="Several choices, with help">
          <MultiSelector
            triggerDisplay="labels"
            label="Classification"
            labelTooltip="Up to 5 tags. Type a new one to add it."
            options={tags}
            value={classification}
            onChange={setClassification}
            hasSearch
            hasClear
            isOptional
          />
        </Specimen>
        <Specimen id="field-radio-list" label="A few exclusive choices">
          <RadioList label="Decision" value={decision} onChange={setDecision}>
            <RadioListItem value="approved" label="Approve" description="The risk is accepted until the review date." />
            <RadioListItem value="rejected" label="Reject" description="The owner proposes another treatment." />
          </RadioList>
        </Specimen>
        <Specimen id="field-checkbox-list" label="Several independent choices">
          <CheckboxList label="Hosting" isOptional value={hosting} onChange={setHosting}>
            <CheckboxListItem value="aws" label="Amazon Web Services" />
            <CheckboxListItem value="gcp" label="Google Cloud" />
            <CheckboxListItem value="azure" label="Microsoft Azure" />
          </CheckboxList>
        </Specimen>
        <Specimen id="field-number" label="Number with units">
          <NumberInput label="Review interval" labelTooltip="Leave empty to review on the date above only." units="months" value={interval} onChange={setInterval} isOptional />
        </Specimen>
        <Specimen id="field-date" label="Date">
          <DateField label="Review date" value={undefined} onChange={() => undefined} />
        </Specimen>
        <Specimen id="field-files" label="Files">
          <FilesField label="Attachments" labelTooltip="PDF, Word or images, up to 25 MB each." files={[]} onChange={() => undefined} />
        </Specimen>
        <Specimen id="field-row" label="Two related fields side by side">
          <FormRow>
            <Selector label="Impact" placeholder="Not set" options={scores} value={null} onChange={() => undefined} hasClear isOptional />
            <Selector label="Residual impact" placeholder="Not set" options={scores} value={null} onChange={() => undefined} hasClear isOptional />
          </FormRow>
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

type Open = "form" | "confirm" | "reason" | "info" | "form-drawer" | "long-form-drawer" | "info-drawer" | "peek" | null;

/** Every dialog and drawer, each behind the button that opens it. */
export function OverlayGroups() {
  const [open, setOpen] = useState<Open>(null);
  const [reason, setReason] = useState("");
  const [name, setName] = useState("");
  const { showMissing, missingStatus } = useMissingInput(name.trim() ? null : ["title", "Enter a title to add the risk."], open);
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
        <Specimen id="drawer-form-long" label="Form drawer, wide, in sections">
          <Button label="New risk in a drawer" variant="secondary" onClick={() => setOpen("long-form-drawer")} />
        </Specimen>
        <Specimen id="drawer-info" label="Read-only side panel">
          <Button label="Inspect check" variant="secondary" onClick={() => setOpen("info-drawer")} />
        </Specimen>
        <Specimen id="drawer-peek" label="Record peek">
          <Button label="Peek at a control" variant="secondary" onClick={() => setOpen("peek")} />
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
      <FormDrawer
        title="New risk"
        size="wide"
        isOpen={open === "long-form-drawer"}
        onClose={close}
        onSubmit={close}
        submitLabel="Add risk"
        isSubmitting={false}
        isDirty={false}
        onMissing={showMissing}
      >
        <TextInput label="Title" value={name} onChange={setName} status={missingStatus("title")} />
        <TextArea label="Risk statement" rows={3} value="" onChange={() => undefined} />
        <PersonPicker label="Risk owner" people={people} value="" onChange={() => undefined} />
        <ContentStack as="section" aria-labelledby="gallery-assessment-heading">
          <Heading id="gallery-assessment-heading" level={3} accessibilityLevel={2}>Assessment</Heading>
          <Selector label="Likelihood" placeholder="Not set" options={scores} value={null} onChange={() => undefined} hasClear isOptional />
          <Selector label="Impact" placeholder="Not set" options={scores} value={null} onChange={() => undefined} hasClear isOptional />
          <Selector
            label="Residual likelihood"
            labelTooltip="Likelihood after planned treatment controls take effect."
            placeholder="Not set"
            options={scores}
            value={null}
            onChange={() => undefined}
            hasClear
            isOptional
          />
        </ContentStack>
        <ContentStack as="section" aria-labelledby="gallery-treatment-heading">
          <Heading id="gallery-treatment-heading" level={3} accessibilityLevel={2}>Treatment plan</Heading>
          <Selector label="Treatment strategy" placeholder="Not set" options={scores} value={null} onChange={() => undefined} hasClear isOptional />
          <DateField label="Review date" value={undefined} onChange={() => undefined} isOptional />
        </ContentStack>
      </FormDrawer>
      <PeekPanel
        title="Backups are restored and tested"
        subtitle="CTL-014 · Operational"
        isOpen={open === "peek"}
        onClose={close}
        onPrevious={() => undefined}
        onNext={() => undefined}
        footer={<Button label="Open full record" variant="secondary" />}
      >
        <Facts
          placement="peek"
          aria-label="Control facts"
          items={[
            { label: "Owner", value: <Person person={priya} /> },
            { label: "Evidence health", value: <CheckResultBadge result="passed" /> },
            { label: "Next review", value: <DateText value="2027-03-01" /> },
          ]}
        />
        <PeekBlock title="Objective">
          <Text>Production data can be restored within the recovery time objective, and the restore is proven every quarter.</Text>
        </PeekBlock>
        <PeekBlock title="Scope">
          <Text>Production databases and object storage in every region.</Text>
        </PeekBlock>
        <RecordSections
          label="Control sections"
          sections={[
            { label: "Evidence", href: "#evidence", count: 4 },
            { label: "Requirements", href: "#requirements", count: 3 },
            { label: "History", href: "#history" },
          ]}
        />
      </PeekPanel>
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
