import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import StatementControlCatalog from "./StatementControlCatalog";
import {
  applicabilityLabels, implementationLabels, isImplementation, normalizeStatement, statementLimit,
  type DraftEntry, type StatementField, type StatementInput,
} from "./transport";

const statusOptions = Object.entries(implementationLabels).map(([value, label]) => ({ value, label }));

export default function StatementForm({ access, busy, error, onAccessError, save, cancel }: {
  access: WorkspaceAccess; busy: boolean; error: string; onAccessError: (failure: unknown) => void;
  save: (input: StatementInput) => void; cancel: () => void;
}) {
  const [title, setTitle] = useState("");
  const [selected, setSelected] = useState(() => new Map<string, DraftEntry>());
  const [showSelected, setShowSelected] = useState(false);
  const [editing, setEditing] = useState<string>();
  const [problem, setProblem] = useState<FieldProblem<StatementField> | null>(null);
  const serverError = useServerError(error, problem);
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => { heading.current?.focus(); }, []);

  function pin(control: Control) {
    setSelected((previous) => {
      const existing = previous.get(control.id);
      if (!existing && previous.size >= statementLimit) return previous;
      return new Map(previous).set(control.id, { rationale: "", implementationStatus: null, ...existing, control });
    });
    setShowSelected(true);
  }

  function bulkPin(controls: Control[]) {
    setSelected((previous) => {
      const additions = controls.filter(({ id }) => !previous.has(id));
      if (previous.size + additions.length > statementLimit) return previous;
      const next = new Map(previous);
      for (const control of additions) next.set(control.id, { control, rationale: "", implementationStatus: null });
      return next;
    });
  }

  function edit(id: string, update: Partial<Pick<DraftEntry, "rationale" | "implementationStatus">>) {
    setSelected((previous) => {
      const entry = previous.get(id);
      return entry ? new Map(previous).set(id, { ...entry, ...update }) : previous;
    });
  }

  function remove(id: string) {
    setSelected((previous) => {
      const next = new Map(previous);
      next.delete(id);
      return next;
    });
    if (editing === id) setEditing(undefined);
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const result = normalizeStatement(title, [...selected.values()]);
    if ("error" in result) {
      setProblem(result.error);
      const rationaleOf = /^rationale:(.+)$/.exec(result.error.field)?.[1];
      if (rationaleOf) {
        setShowSelected(true);
        setEditing(rationaleOf);
      }
      return;
    }
    setProblem(null);
    serverError.submitted();
    save(result.value);
  }

  return (
    <VStack as="section" aria-labelledby="new-applicability-statement-heading" gap={3}>
      <Heading id="new-applicability-statement-heading" level={2} ref={heading} tabIndex={-1}>New statement</Heading>
      <form noValidate onSubmit={submit} onChange={serverError.edited}>
        <VStack gap={4}>
          <TextInput label="Title" value={title} onChange={setTitle} isRequired isDisabled={busy} width="min(100%, 42rem)"
            status={fieldStatus(problem, "title")} />
          <VStack as="section" aria-labelledby="selected-statement-entries-heading" gap={2}>
            <Heading level={3} id="selected-statement-entries-heading">Selected statement entries</Heading>
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Text as="p" type="supporting" role="status">{selected.size} of {statementLimit} controls selected</Text>
              {selected.size > 0 && (
                <Button type="button" label={showSelected ? "Hide selected entries" : "View selected entries"} variant="ghost"
                  isDisabled={busy} aria-expanded={showSelected} onClick={() => setShowSelected((open) => !open)} />
              )}
            </HStack>
            {problem?.field === "entries" && <FieldStatus type="error" variant="detached" message={problem.message} />}
            {showSelected && selected.size > 0 && (
              <List aria-label="Selected statement entries" hasDividers density="compact">
                {[...selected.values()].map(({ control, rationale, implementationStatus }) => (
                  <ListItem key={control.id} label={<Text weight="semibold">{control.title}</Text>} description={(
                    <VStack gap={2}>
                      <Text type="supporting">Control {control.id} · Revision {control.revision} · {applicabilityLabels[control.applicability]}</Text>
                      <HStack wrap="wrap" gap={2}>
                        <Button type="button" label={editing === control.id ? "Close statement entry" : `Edit ${control.title} (control ${control.id})`}
                          variant="ghost" isDisabled={busy} aria-expanded={editing === control.id}
                          onClick={() => setEditing((id) => id === control.id ? undefined : control.id)} />
                        <Button type="button" label={`Remove ${control.title} (control ${control.id})`} variant="ghost"
                          isDisabled={busy} onClick={() => remove(control.id)} />
                      </HStack>
                      {editing === control.id && (
                        <>
                          <TextArea label="Statement rationale" value={rationale} onChange={(value) => edit(control.id, { rationale: value })}
                            isOptional isDisabled={busy} rows={3} status={fieldStatus(problem, `rationale:${control.id}`)} />
                          <Selector label="Implementation status" value={implementationStatus} options={statusOptions} hasClear isOptional
                            isDisabled={busy} width="100%" onChange={(value) => {
                              if (value === null || isImplementation(value)) edit(control.id, { implementationStatus: value });
                            }} />
                        </>
                      )}
                    </VStack>
                  )} />
                ))}
              </List>
            )}
          </VStack>
          <StatementControlCatalog access={access} disabled={busy} selected={selected} onAccessError={onAccessError}
            onPin={pin} onBulkPin={bulkPin} />
          {serverError.shown && <Banner status="error" role="alert" title={serverError.shown} />}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label="Save statement" isDisabled={busy} isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={cancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
