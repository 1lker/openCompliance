import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { Actions, ContentStack } from "../../ui/layout";
import { FormDialog } from "../../ui/overlay/Dialogs";
import type { CustomDomain } from "../types";

/** A host name of at least two labels, letters, digits and hyphens only. */
const HOST_NAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

/** What the operator typed as a host name, or undefined when it is not one. Blank is null. */
export function parseCustomDomain(raw: string): string | null | undefined {
  const name = raw.trim().replace(/\.$/, "").toLowerCase();
  if (name === "") return null;
  return HOST_NAME.test(name) ? name : undefined;
}

/** Names many organisations give the page, offered on the organisation's own domain. */
const SUGGESTED_LABELS = ["trust", "security", "compliance"];
/** Hosts whose parent is not the organisation's domain: an address, or a name a DNS or hosting service lends out. */
const NOT_OWN_DOMAIN = /^(\d{1,3}(\.\d{1,3}){3}|localhost|.*\.(sslip\.io|nip\.io|duckdns\.org|herokuapp\.com|onrender\.com|fly\.dev|vercel\.app|netlify\.app|run\.app|azurewebsites\.net|amazonaws\.com|localhost|local|internal))$/;
/** A parent that is a registry's own suffix, such as `co.uk` or `com.tr`, not an organisation's domain. */
const REGISTRY_SUFFIX = /^(co|com|org|net|gov|edu|ac)\.[a-z]{2}$/;

/**
 * Addresses to offer for the page, on the domain the app itself runs under: `compliance.example.com` gives
 * `trust.example.com` and `security.example.com`. None where the app's host does not show the organisation's domain.
 */
export function suggestedDomains(appHost: string): string[] {
  const host = appHost.toLowerCase();
  const labels = host.split(".");
  if (labels.length < 3 || NOT_OWN_DOMAIN.test(host)) return [];
  const parent = labels.slice(1).join(".");
  if (REGISTRY_SUFFIX.test(parent)) return [];
  return SUGGESTED_LABELS
    .map((label) => `${label}.${parent}`)
    .filter((name) => name !== host && parseCustomDomain(name) === name);
}

/**
 * DESIGN.md §1.6 FormDialog: the organisation's own domain for the public page. A new domain gets
 * a new DNS record to publish; leaving the field blank removes the domain.
 */
export default function EditCustomDomainDialog({
  customDomain,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  customDomain: CustomDomain | null;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (domain: string | null) => void;
}) {
  const { t } = useTranslation("trust-center");
  const [value, setValue] = useState(customDomain?.domain ?? "");
  const [problem, setProblem] = useState<string>();
  const suggestions = suggestedDomains(window.location.hostname).filter((name) => name !== value.trim().toLowerCase());

  function submit() {
    if (busy) return;
    const domain = parseCustomDomain(value);
    if (domain === undefined) {
      setProblem(t("domain.invalid"));
      return;
    }
    onSubmit(domain);
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={customDomain ? t("domain.edit") : t("domain.add")}
      subtitle={t("domain.hint")}
      submitLabel={t("domain.save")}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <ContentStack>
        <TextInput
          label={t("domain.name")}
          labelTooltip={t("domain.example")}
          value={value}
          isOptional
          isDisabled={busy}
          onChange={(next) => {
            setValue(next);
            if (problem) setProblem(undefined);
          }}
          status={problem ? { type: "error", message: problem } : undefined}
        />
        {suggestions.length > 0 ? (
          <ContentStack as="section" aria-label={t("domain.suggestions")}>
            <Text color="secondary">{t("domain.suggestions")}</Text>
            <Actions>
              {suggestions.map((name) => (
                <Button
                  key={name}
                  label={name}
                  variant="secondary"
                  isDisabled={busy}
                  onClick={() => {
                    setValue(name);
                    setProblem(undefined);
                  }}
                />
              ))}
            </Actions>
          </ContentStack>
        ) : null}
      </ContentStack>
    </FormDialog>
  );
}
