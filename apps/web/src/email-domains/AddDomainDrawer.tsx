import { connectorText } from "../connectors/connectorText";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { DOMAIN_MAX } from "../shared/limits";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import type { EmailDomain } from "./transport";

type Field = "domain" | "selectors";

const DMARC_PREFIX = "_dmarc.";
const DKIM_INFIX = "._domainkey.";
const DOMAIN = new RegExp(`^(?=.{3,${DOMAIN_MAX}}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]*[a-z0-9]$`);
const SELECTOR = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const ASCII = /^[\x20-\x7e]*$/;
const HOST_ONLY = /^[^\s/:?#@[\]]+$/;
const domainRuleText = () => connectorText("providers.emailDomains.enterTheDomainNameOnlySuchAsExample");
const selectorRuleText = () => connectorText("providers.emailDomains.dkimSelectorsYourDomainSignsMailWithSuch");

function normalized(text: string) {
  return text.trim().replace(/\.$/, "").toLowerCase();
}

export function parseDomain(text: string): string | null {
  const name = normalized(text);
  return DOMAIN.test(name) && DMARC_PREFIX.length + name.length <= DOMAIN_MAX ? name : null;
}

/** For an international name, the xn-- form DNS reads it in, as the browser converts it; null otherwise. */
function internationalForm(name: string): string | null {
  if (!HOST_ONLY.test(name)) return null;
  try {
    return parseDomain(new URL(`http://${name}`).hostname);
  } catch {
    return null;
  }
}

/** What to enter instead of an international name, or nothing for a name in ASCII. */
function internationalHint(text: string): string | undefined {
  const name = normalized(text);
  if (ASCII.test(name)) return undefined;
  const form = internationalForm(name);
  return form === null ? connectorText("providers.emailDomains.internationalNamesGoInTheirXnForm") : connectorText("providers.emailDomains.internationalNamesGoInTheirXnFormEnter", { v0: form });
}

export function parseSelectors(text: string, domain: string | null): string[] | null {
  const items = text.split(/[\n,]/).map((item) => item.trim().toLowerCase()).filter(Boolean);
  const fits = (item: string) => domain === null || item.length + DKIM_INFIX.length + domain.length <= DOMAIN_MAX;
  if (items.some((item) => !SELECTOR.test(item) || !fits(item))) return null;
  return [...new Set(items)];
}

function domainProblem(text: string): FieldProblem<Field> | null {
  if (text.trim() === "") return { field: "domain", message: connectorText("providers.emailDomains.enterADomain") };
  const international = internationalHint(text);
  if (international) return { field: "domain", message: international };
  if (parseDomain(text) === null) return { field: "domain", message: connectorText("providers.emailDomains.enterAValidDomain") };
  return null;
}

function selectorsProblem(text: string, domain: string | null): FieldProblem<Field> | null {
  return parseSelectors(text, domain) === null
    ? { field: "selectors", message: connectorText("providers.emailDomains.enterValidSigningKeyNamesDKIMSelectors") }
    : null;
}

/** The form that adds or edits a domain: its name, whether it sends mail, and the DKIM selectors it signs with. */
export default function AddDomainDrawer({ isOpen, initial, busy, error, onSave, onClose }: {
  isOpen: boolean;
  initial?: EmailDomain;
  busy: boolean;
  error: string;
  onSave: (domain: { name: string; sendsMail: boolean; selectors: string[] }) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const editing = initial !== undefined;
  const initialParked = initial ? !initial.sendsMail : false;
  const initialSelectors = initial ? initial.selectors.join("\n") : "";
  const [name, setName] = useState(initial?.name ?? "");
  const [parked, setParked] = useState(initialParked);
  const [selectors, setSelectors] = useState(initialSelectors);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const serverError = useServerError(error, problem);
  const serverErrorRef = useRef(serverError);
  serverErrorRef.current = serverError;

  useEffect(() => {
    if (!isOpen) return;
    setName(initial?.name ?? "");
    setParked(initial ? !initial.sendsMail : false);
    setSelectors(initial ? initial.selectors.join("\n") : "");
    setProblem(null);
    setFocusInvalid(0);
    serverErrorRef.current.submitted();
  }, [isOpen, initial]);

  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);

  const domain = editing ? initial.name : parseDomain(name);
  // A parked domain signs nothing, so the selectors field is not shown and whatever it holds is not read.
  const listed = parked ? [] : parseSelectors(selectors, domain);
  const isDirty = editing
    ? parked !== initialParked || (!parked && selectors !== initialSelectors)
    : name !== "" || selectors !== "" || parked;

  function clearField(field: Field) {
    setProblem((current) => (current?.field === field ? null : current));
  }

  function submit() {
    if (busy) return;
    const next = (editing ? null : domainProblem(name)) ?? (parked ? null : selectorsProblem(selectors, domain));
    setProblem(next);
    if (next || domain === null || listed === null) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    onSave({ name: domain, sendsMail: !parked, selectors: listed });
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={editing ? t("providers.emailDomains.editDomain") : t("providers.emailDomains.addDomain")}
      subtitle={editing ? initial.name : undefined}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={editing ? t("providers.emailDomains.saveChanges") : t("providers.emailDomains.addDomain")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={form}
    >
      {!editing && <Text type="supporting" color="secondary">{t("providers.emailDomains.readsPublicDNSRecordsOnlyNoCredentialsNeeded")}</Text>}
      {!editing && (
        <TextInput
          label={t("providers.emailDomains.domain")}
          labelTooltip={domainRuleText()}
          value={name}
          onChange={(value) => { setName(value); setProblem(null); }}
          onBlur={() => { if (name.trim()) setProblem((current) => current ?? domainProblem(name)); }}
          isDisabled={busy}
          autoComplete="off"
          hasSpellCheck={false}
          status={fieldStatus(problem, "domain")}
        />
      )}
      <CheckboxInput
        label={t("providers.emailDomains.thisDomainNeverSendsMail")}
        description={t("providers.emailDomains.checksThatAnUnusedParkedDomainAllowsNo")}
        value={parked}
        onChange={(checked) => {
          setParked(checked);
          if (checked) clearField("selectors");
        }}
        isDisabled={busy}
      />
      {!parked && (
        <TextArea
          label={t("providers.emailDomains.signingKeyNames")}
          isOptional
          labelTooltip={selectorRuleText()}
          value={selectors}
          onChange={(value) => { setSelectors(value); clearField("selectors"); }}
          onBlur={() => { if (selectors.trim()) setProblem((current) => current ?? selectorsProblem(selectors, domain)); }}
          isDisabled={busy}
          status={fieldStatus(problem, "selectors")}
        />
      )}
    </FormDrawer>
  );
}
