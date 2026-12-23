import { useTranslation } from "react-i18next";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { formatCount } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { mapControl, unmapControl, type MappedControl, type PackKey, type Requirement } from "./transport";

/** The chosen sub-clauses of each control, by control ID. */
type Choices = Record<string, string[]>;

const chosenFor = (choices: Choices, controlId: string) => choices[controlId] ?? [];

/** The requirements inside `section`, at any depth, that controls are mapped to. */
export function requirementsInside(requirements: Requirement[], section: string): Requirement[] {
  const inside = new Set([section]);
  // Requirements come in outline order, so a parent is always read before its children.
  return requirements.filter((requirement) => {
    if (!requirement.parent || !inside.has(requirement.parent)) return false;
    inside.add(requirement.identifier);
    return requirement.state !== "section";
  });
}

/**
 * Moves the controls mapped to a clause, from before the framework listed its sub-clauses, to the sub-clauses the
 * team chooses. A control with none chosen stays on the clause.
 */
export default function PlaceControlsDrawer({ access, pack, requirements, section, onClose, onPlaced, onChanged, onScopeFailure }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirements: Requirement[];
  section: Requirement;
  onClose: () => void;
  onPlaced: (controlSummary: string, identifiers: string[]) => void;
  /** Some controls moved before a later one failed. */
  onChanged: () => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const targets = requirementsInside(requirements, section.identifier);
  const alreadyMapped = (controlId: string) => targets
    .filter((target) => target.controls.some((control) => control.controlId === controlId))
    .map((target) => target.identifier);
  const [controls, setControls] = useState<MappedControl[]>(section.controls);
  // A sub-clause the control is mapped to already starts chosen, and stays so.
  const [initial] = useState<Choices>(() => Object.fromEntries(
    section.controls.map((control) => [control.controlId, alreadyMapped(control.controlId)]),
  ));
  const [choices, setChoices] = useState<Choices>(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const placing = controls.filter((control) => chosenFor(choices, control.controlId).length > 0);

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || placing.length === 0 || busy) return;
    setBusy(true);
    setError("");
    const placed = new Set<string>();
    try {
      for (const { controlId } of placing) {
        for (const identifier of chosenFor(choices, controlId)) {
          if (chosenFor(initial, controlId).includes(identifier)) continue;
          const key = `${identifier}:${controlId}`;
          const requestId = requests.current.get(key) ?? createRequestId();
          requests.current.set(key, requestId);
          await mapControl(access, pack, identifier, controlId, requestId, withRequestTimeout(signal));
        }
        // The clause lets go of the control only once every chosen sub-clause holds it.
        await unmapControl(access, pack, section.identifier, controlId, withRequestTimeout(signal));
        placed.add(controlId);
      }
      const identifiers = targets.map((target) => target.identifier)
        .filter((identifier) => placing.some((control) => chosenFor(choices, control.controlId).includes(identifier)));
      onPlaced(t("controlCount", { count: placed.size, value: formatCount(placed.size) }), identifiers);
    } catch (failure) {
      if (signal.aborted) return;
      setControls((current) => current.filter((control) => !placed.has(control.controlId)));
      if (onScopeFailure(failure)) return;
      setError(t("couldNotMapTheControlTryAgain"));
      onChanged();
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen
      title={t("chooseSubClauses")}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={placing.length > 1 ? t("map1Controls", { value: formatCount(placing.length) }) : t("mapControl")}
      isSubmitting={busy}
      disabledReason={placing.length === 0 ? t("chooseAtLeastOneSubClause") : undefined}
      isDirty={controls.some(({ controlId }) => chosenFor(choices, controlId).length !== chosenFor(initial, controlId).length)}
      error={error || undefined}
    >
      <FormLayout>
        {controls.map(({ controlId, title }) => (
          <MultiSelector
            key={controlId}
            label={title}
            triggerDisplay="labels"
            placeholder={t("chooseSubClauses")}
            options={targets.map((target) => ({
              value: target.identifier,
              label: `${target.identifier} ${target.title}`,
              disabled: chosenFor(initial, controlId).includes(target.identifier),
            }))}
            value={chosenFor(choices, controlId)}
            onChange={(identifiers) => setChoices((current) => ({ ...current, [controlId]: identifiers }))}
            isDisabled={busy}
          />
        ))}
      </FormLayout>
    </FormDrawer>
  );
}
