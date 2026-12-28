import { List, ListItem } from "@astryxdesign/core/List";
import { useId, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { Notice } from "../states/Notice";
import "./fields.css";
import { TextLink } from "../layout/TextLink";

export interface FormErrorSummaryItem {
  key: string;
  label: string;
  message: string;
  targetId?: string;
  focus: () => void;
}

const OPTIONALITY_SUFFIX = /\s*[\u2219\u00B7]\s*(?:Optional|Required)\s*$/i;
const FOCUSABLE_SELECTOR = [
  'input:not([type="hidden"]):not(:disabled)',
  "textarea:not(:disabled)",
  "select:not(:disabled)",
  "button:not(:disabled)",
  '[role="combobox"]:not([aria-disabled="true"])',
  '[tabindex]:not([tabindex="-1"]):not([aria-disabled="true"])',
].join(", ");

/** A `MissingNote`, which belongs to no single control and takes the focus itself. */
const MISSING_NOTE_SELECTOR = "[data-oc-missing-note]";

function cleanLabel(raw: string | null | undefined): string {
  return (raw ?? "").replace(OPTIONALITY_SUFFIX, "").replace(/\s+/g, " ").trim();
}

function isFocusable(element: HTMLElement): boolean {
  if (element.hasAttribute("disabled") || element.getAttribute("aria-disabled") === "true") return false;
  if (element.hasAttribute("hidden")) return false;
  return element.tabIndex >= 0;
}

function resolveFocusTarget(element: HTMLElement | null): HTMLElement | null {
  if (!element) return null;
  const role = element.getAttribute("role");
  if (role === "radiogroup" || role === "group") {
    const checked = element.querySelector<HTMLElement>(
      'input[type="radio"]:checked:not(:disabled), input[type="checkbox"]:checked:not(:disabled)',
    );
    if (checked) return checked;
    const first = element.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
    if (first) return first;
  }
  if (isFocusable(element)) return element;
  return element.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
}

function focusElement(target: HTMLElement | null) {
  if (!target || !target.isConnected) return;
  target.scrollIntoView({ block: "nearest" });
  target.focus();
}

function findDescribedControls(form: HTMLFormElement, statusId: string): HTMLElement[] {
  const matches: HTMLElement[] = [];
  for (const element of form.querySelectorAll<HTMLElement>("[aria-describedby]")) {
    const ids = element.getAttribute("aria-describedby")?.split(/\s+/) ?? [];
    if (ids.includes(statusId)) matches.push(element);
  }
  return matches;
}

function readLabelForControl(
  form: HTMLFormElement,
  statusEl: HTMLElement | null,
  control: HTMLElement | null,
): string {
  const fieldContainer = statusEl?.closest(".astryx-field") ?? control?.closest(".astryx-field");
  if (fieldContainer) {
    const labelEl = fieldContainer.querySelector<HTMLElement>(".astryx-field-label");
    const text = cleanLabel(labelEl?.textContent);
    if (text) return text;
  }
  if (control?.id) {
    for (const labelEl of form.querySelectorAll<HTMLLabelElement>("label[for]")) {
      if (labelEl.htmlFor === control.id) {
        const text = cleanLabel(labelEl.textContent);
        if (text) return text;
      }
    }
  }
  const labelledBy = control?.getAttribute("aria-labelledby")?.split(/\s+/).filter(Boolean) ?? [];
  if (labelledBy.length > 0) {
    // Use the first label reference so compound widgets (such as Typeahead tokens) report only the field name.
    const firstLabel = form.ownerDocument.getElementById(labelledBy[0]!);
    const text = cleanLabel(firstLabel?.textContent);
    if (text) return text;
  }
  const ariaLabel = cleanLabel(control?.getAttribute("aria-label"));
  if (ariaLabel) return ariaLabel;

  const previous = (statusEl?.closest(MISSING_NOTE_SELECTOR) ?? statusEl)?.previousElementSibling;
  if (previous instanceof HTMLElement) {
    const heading = previous.querySelector<HTMLElement>('h1, h2, h3, [role="heading"], .astryx-field-label');
    const text = cleanLabel(heading?.textContent);
    if (text) return text;
  }
  return "";
}

/** The part of the window's height a field and its message may take together and still be shown at once. */
const FIELD_WITH_MESSAGE_SHARE = 0.6;

/**
 * Focus scrolls only the control itself into view, so under a field at the edge of a long form the message stayed out
 * of sight and the press looked like nothing had happened. A field too tall to show with its message keeps the control.
 */
function showMessageWith(control: HTMLElement | null, message: HTMLElement) {
  if (!control) return;
  const distance = message.getBoundingClientRect().bottom - control.getBoundingClientRect().top;
  if (distance > 0 && distance < window.innerHeight * FIELD_WITH_MESSAGE_SHARE) message.scrollIntoView({ block: "nearest" });
}

/**
 * Reads every visible field validation error inside a `<form>` in DOM order so `FormDrawer` can show a
 * summary automatically for every drawer form without per-form wiring.
 */
export function harvestFormErrors(
  form: HTMLFormElement,
  excludeRoot?: HTMLElement | null,
): FormErrorSummaryItem[] {
  const items: FormErrorSummaryItem[] = [];
  const coveredControls = new Set<HTMLElement>();
  const seenStatus = new Set<HTMLElement>();

  for (const statusEl of form.querySelectorAll<HTMLElement>('.astryx-field-status[data-type="error"]')) {
    if (excludeRoot?.contains(statusEl) || seenStatus.has(statusEl)) continue;
    seenStatus.add(statusEl);
    const message = statusEl.textContent?.replace(/\s+/g, " ").trim() ?? "";
    if (!message) continue;

    let control = statusEl.closest<HTMLElement>(MISSING_NOTE_SELECTOR);
    if (!control && statusEl.id) {
      const described = findDescribedControls(form, statusEl.id);
      control = described.find((el) => isFocusable(el)) ?? described[0] ?? null;
    }
    if (!control) {
      const fieldContainer = statusEl.closest<HTMLElement>(".astryx-field");
      control = fieldContainer?.querySelector<HTMLElement>('[aria-invalid="true"]')
        ?? fieldContainer?.querySelector<HTMLElement>(FOCUSABLE_SELECTOR)
        ?? null;
    }
    if (!control && statusEl.previousElementSibling instanceof HTMLElement) {
      control = statusEl.previousElementSibling.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
    }

    const focusTarget = resolveFocusTarget(control) ?? control;
    if (control) coveredControls.add(control);
    if (focusTarget) coveredControls.add(focusTarget);

    const label = readLabelForControl(form, statusEl, control ?? focusTarget);
    const targetId = focusTarget?.id || undefined;
    items.push({
      key: `${statusEl.id || label || items.length}:${message}`,
      label,
      message,
      targetId,
      focus: () => {
        focusElement(focusTarget);
        showMessageWith(focusTarget, statusEl);
      },
    });
  }

  for (const invalidEl of form.querySelectorAll<HTMLElement>('[aria-invalid="true"]')) {
    if (excludeRoot?.contains(invalidEl) || coveredControls.has(invalidEl)) continue;
    const focusTarget = resolveFocusTarget(invalidEl) ?? invalidEl;
    if (coveredControls.has(focusTarget)) continue;

    let message = "";
    const messageIds = [
      ...(invalidEl.getAttribute("aria-errormessage")?.split(/\s+/) ?? []),
      ...(invalidEl.getAttribute("aria-describedby")?.split(/\s+/) ?? []),
    ].filter(Boolean);
    for (const id of messageIds) {
      const node = form.ownerDocument.getElementById(id);
      if (node && node.getAttribute("data-type") === "error") {
        message = node.textContent?.replace(/\s+/g, " ").trim() ?? "";
        if (message) break;
      }
    }
    if (!message) continue;

    coveredControls.add(invalidEl);
    coveredControls.add(focusTarget);
    const label = readLabelForControl(form, null, invalidEl);
    items.push({
      key: `${focusTarget.id || label || items.length}:${message}`,
      label,
      message,
      targetId: focusTarget.id || undefined,
      focus: () => focusElement(focusTarget),
    });
  }

  return items;
}

export function sameErrorSummary(
  left: readonly FormErrorSummaryItem[],
  right: readonly FormErrorSummaryItem[],
): boolean {
  return left.length === right.length && left.every(
    (item, index) => item.key === right[index]?.key
      && item.label === right[index]?.label
      && item.message === right[index]?.message
      && item.targetId === right[index]?.targetId,
  );
}

/** A note in brackets at the end of a label, such as "(UTC)", which a message about the field does not repeat. */
const TRAILING_NOTE = /\s*[(（][^)）]*[)）]$/;

/** The message already says which field it is about, so its label in front would say the same thing twice. */
function namesField({ label, message }: FormErrorSummaryItem): boolean {
  return message.toLocaleLowerCase().includes(label.replace(TRAILING_NOTE, "").toLocaleLowerCase());
}

/**
 * Shared validation error summary shown at the top of a form when a submit fails with multiple invalid fields.
 * Built on the shared `Notice` (error, not live) inside a programmatically focused region so screen
 * readers announce it once when focus moves to it and stay silent while the list shrinks during field edits.
 * Each item is a link to its field in primary ink at medium weight, with no underline until it is hovered (the app's
 * one link style outside running text).
 */
export function FormErrorSummary({
  items,
  summaryRef,
}: {
  items: readonly FormErrorSummaryItem[];
  summaryRef?: RefObject<HTMLDivElement | null>;
}) {
  const { t } = useTranslation("shell-home");
  const titleId = useId();
  if (items.length === 0) return null;
  const heading = t("formErrors", { count: items.length });

  return (
    <div ref={summaryRef} tabIndex={-1} role="region" aria-labelledby={titleId}>
      <Notice
        status="error"
        announcement="none"
        title={<span id={titleId}>{heading}</span>}
      >
        <List density="compact" edge="flush">
          {items.map((item) => {
            const text = !item.label || namesField(item) ? item.message : `${item.label}: ${item.message}`;
            return (
              <ListItem
                key={item.key}
                label={(
                  <TextLink
                    href={item.targetId ? `#${item.targetId}` : "#"}
                    color="primary"
                    onClick={(event) => {
                      event.preventDefault();
                      item.focus();
                    }}
                  >
                    {text}
                  </TextLink>
                )}
              />
            );
          })}
        </List>
      </Notice>
    </div>
  );
}
