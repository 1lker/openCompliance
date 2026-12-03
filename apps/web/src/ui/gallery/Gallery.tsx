import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Theme } from "@astryxdesign/core/theme";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type ReactNode } from "react";
import { useAppearance } from "../../appearance";
import "../../styles.css";
import { DateField } from "../DateField";
import { DateText } from "../DateText";
import { Identifier } from "../Identifier";
import { PageHeader } from "../PageHeader";
import { Person, type PersonRecord } from "../Person";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../status/CheckResultBadge";
import { DueText, type TimeState } from "../status/DueText";
import { LIFECYCLE_FORMS, LifecycleText, type Lifecycle } from "../status/LifecycleText";
import { OC_ICON_NAMES } from "../icons";
import "./gallery.css";

const priya: PersonRecord = { id: "mem_4k2p9", displayName: "Priya Shah", active: true };
const daniel: PersonRecord = { id: "mem_8d1x3", displayName: "Daniel Okafor", active: true };
const former: PersonRecord = { id: "mem_2m7q5", displayName: "Maria Gonzalez", active: false };
const unnamed: PersonRecord = { id: "mem_9s4c1", displayName: "", active: true };
const longName: PersonRecord = {
  id: "mem_7z3n6",
  displayName: "Alexandra Konstantinopoulou-Featherstonehaugh",
  active: true,
};

const revisionFingerprint = "sha256:4be1a07f6d9c2e51b83a0f4c7d29e6b1a5c38d70f4e92b6a1c05d83e7f2ac09a";
const asOf = "2026-12-03T09:00:00Z";

const checkResults = Object.keys(CHECK_RESULT_FORMS) as CheckResult[];
const lifecycles = Object.keys(LIFECYCLE_FORMS) as Lifecycle[];
const timeStates: { state: TimeState; date: string | null; prefix?: string }[] = [
  { state: "overdue", date: "2026-11-28" },
  { state: "due_soon", date: "2026-12-22" },
  { state: "expired", date: "2027-01-14" },
  { state: "stale", date: "2026-11-02T06:00:00Z" },
  { state: "period_ended", date: "2026-12-31" },
  { state: "none", date: "2027-01-14", prefix: "Expires" },
  { state: "none", date: null },
];

function Specimen({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  return (
    <div className="gallery-specimen" data-testid={id}>
      <Text type="supporting" color="secondary">{label}</Text>
      <div className="gallery-specimen-body">{children}</div>
    </div>
  );
}

function Group({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="gallery-group">
      <Heading level={2} id={id}>{title}</Heading>
      <VStack gap={2}>{children}</VStack>
    </section>
  );
}

export default function Gallery() {
  const { appearance, theme } = useAppearance();
  const [date, setDate] = useState<DateInputProps["value"]>("2026-12-03");
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <main className="gallery">
        <PageHeader
          title="Shared display components"
          description="People, identifiers, dates and statuses as every screen shows them."
          primaryAction={<Button label="New control" variant="primary" />}
          secondaryActions={
            <>
              <Button label="Export" variant="secondary" />
              <MoreMenu label="More actions" alignment="end" items={[{ label: "Retire control", onClick: () => undefined }]} />
            </>
          }
        />

        <Group id="gallery-people" title="People">
          <Specimen id="person-owner" label="Owner"><Person person={priya} secondary="Security lead" /></Specimen>
          <Specimen id="person-with-id" label="With ID"><Person person={daniel} showId /></Specimen>
          <Specimen id="person-inactive" label="Left the workspace"><Person person={former} /></Specimen>
          <Specimen id="person-unnamed" label="No name recorded"><Person person={unnamed} /></Specimen>
          <Specimen id="person-no-owner" label="No owner"><Person person={null} /></Specimen>
          <Specimen id="person-no-reviewer" label="No reviewer"><Person person={null} emptyLabel="No reviewer" /></Specimen>
          <Specimen id="person-long-name" label="Long name"><Person person={longName} /></Specimen>
        </Group>

        <Group id="gallery-identifiers" title="Identifiers">
          <Specimen id="identifier-fingerprint" label="Revision fingerprint"><Identifier value={revisionFingerprint} label="revision fingerprint" /></Specimen>
          <Specimen id="identifier-short" label="Short value stays whole"><Identifier value="CC8.1" label="requirement code" /></Specimen>
        </Group>

        <Group id="gallery-dates" title="Dates">
          <Specimen id="date" label="Date"><DateText value="2026-12-03T09:00:00Z" /></Specimen>
          <Specimen id="date-time" label="Date and time"><DateText value="2026-12-03T09:00:00.123456Z" withTime /></Specimen>
          <Specimen id="date-day-end" label="Day end in UTC"><DateText value="2026-12-03T23:59:00Z" withTime /></Specimen>
          <Specimen id="date-field" label="Date field">
            <DateField label="Review date" value={date} onChange={setDate} />
          </Specimen>
        </Group>

        <Group id="gallery-results" title="Check results">
          {checkResults.map((result) => (
            <Specimen key={result} id={`result-${result}`} label={result}><CheckResultBadge result={result} /></Specimen>
          ))}
        </Group>

        <Group id="gallery-lifecycle" title="Lifecycle">
          {lifecycles.map((state) => (
            <Specimen key={state} id={`lifecycle-${state}`} label={state}><LifecycleText state={state} /></Specimen>
          ))}
        </Group>

        <Group id="gallery-time" title="Governing dates">
          {timeStates.map(({ state, date: due, prefix }, index) => (
            <Specimen key={index} id={`time-${index}`} label={due ? state : "no date"}>
              <DueText date={due} state={state} prefix={prefix} />
            </Specimen>
          ))}
          <Specimen id="time-lateness" label="overdue, with lateness"><DueText date="2026-11-28" state="overdue" asOf={asOf} /></Specimen>
        </Group>

        <Group id="gallery-icons" title="Icons">
          <div className="gallery-icons">
            {OC_ICON_NAMES.map((name) => (
              <span key={name} className="gallery-icon" data-icon={name}>
                <Icon icon={name} size="md" />
                <Text type="supporting" color="secondary">{name}</Text>
              </span>
            ))}
          </div>
        </Group>
      </main>
    </Theme>
  );
}
