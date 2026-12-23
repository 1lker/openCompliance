import { formatCount } from "../../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useState } from "react";
import { Actions } from "../../ui/layout";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useOpenedSettings, type SaveOverRead } from "./useOpenedSettings";
import { TRUST_CENTER_TITLE_MAX_CHARS, type TrustCenterLink, type TrustCenterOverview } from "../types";

export interface EditContactInput {
  contactEmail: string | null;
  privacyUrl: string | null;
  links: TrustCenterLink[];
}

type FormState = { contactEmail: string; privacyUrl: string; links: TrustCenterLink[] };

function formState({ settings }: TrustCenterOverview): FormState {
  return { contactEmail: settings.contactEmail ?? "", privacyUrl: settings.privacyUrl ?? "", links: settings.links };
}

type LinkRow = { key: number; label: string; url: string };

type Problems = {
  contactEmail?: string;
  privacyUrl?: string;
  links?: Record<number, { label?: string; url?: string }>;
};

function isHttpsAddress(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.username === "" && url.password === "" && value.startsWith("https://");
  } catch {
    return false;
  }
}

function isEmail(value: string): boolean {
  const at = value.indexOf("@");
  return at > 0 && at === value.lastIndexOf("@") && at < value.length - 1 && !/\s/.test(value);
}

/**
 * DESIGN.md §1.6 FormDialog: where visitors write with questions, the privacy notice, and the
 * organisation's own links, in the order the public page lists them.
 */
export default function EditContactDialog({
  overview,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  /** The Trust Center as it was when the form opened. */
  overview: TrustCenterOverview;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: SaveOverRead<EditContactInput>;
}) {
  const { t } = useTranslation("trust-center");
  const { settings } = overview;
  const [contactEmail, setContactEmail] = useState(settings.contactEmail ?? "");
  const [privacyUrl, setPrivacyUrl] = useState(settings.privacyUrl ?? "");
  const [links, setLinks] = useState<LinkRow[]>(() => settings.links.map((link, key) => ({ key, ...link })));
  const [nextKey, setNextKey] = useState(settings.links.length);
  const [problems, setProblems] = useState<Problems>({});
  const form = useOpenedSettings<FormState>(overview, {
    values: formState,
    fields: () => [
      { key: "contactEmail", label: t("contact.email"), show: (values) => values.contactEmail || t("access.unset") },
      { key: "privacyUrl", label: t("contact.privacy"), show: (values) => values.privacyUrl || t("access.unset") },
      {
        key: "links",
        label: t("contact.links"),
        show: (values) => values.links.map((link) => `${link.label}: ${link.url}`).join("\n") || t("contact.empty"),
      },
    ],
    apply: (merged) => {
      setContactEmail(merged.contactEmail);
      setPrivacyUrl(merged.privacyUrl);
      setLinks(merged.links.map((link, index) => ({ key: nextKey + index, ...link })));
      setNextKey(nextKey + merged.links.length);
    },
  });

  function submit() {
    if (busy) return;
    const email = contactEmail.trim();
    const privacy = privacyUrl.trim();
    const next: Problems = {};
    if (email && !isEmail(email)) next.contactEmail = t("contact.invalidEmail");
    if (privacy && !isHttpsAddress(privacy)) next.privacyUrl = t("contact.invalidUrl");
    const linkProblems: Record<number, { label?: string; url?: string }> = {};
    for (const link of links) {
      const label = link.label.trim();
      const url = link.url.trim();
      const problem: { label?: string; url?: string } = {};
      if (!label) problem.label = t("contact.required");
      else if ([...label].length > TRUST_CENTER_TITLE_MAX_CHARS) problem.label = t("validation.max", { max: formatCount(TRUST_CENTER_TITLE_MAX_CHARS) });
      if (!isHttpsAddress(url)) problem.url = t("contact.invalidUrl");
      if (problem.label || problem.url) linkProblems[link.key] = problem;
    }
    if (Object.keys(linkProblems).length > 0) next.links = linkProblems;
    setProblems(next);
    form.clearChanges();
    if (next.contactEmail || next.privacyUrl || next.links) return;
    const entered = links.map((link) => ({ label: link.label.trim(), url: link.url.trim() }));
    void form.save(
      { contactEmail: email, privacyUrl: privacy, links: entered },
      { contactEmail: email || null, privacyUrl: privacy || null, links: entered },
      onSubmit,
    );
  }

  function updateLink(key: number, change: Partial<LinkRow>) {
    setLinks((current) => current.map((link) => (link.key === key ? { ...link, ...change } : link)));
    if (problems.links?.[key]) {
      setProblems((current) => {
        const rest = { ...current.links };
        delete rest[key];
        return { ...current, links: Object.keys(rest).length > 0 ? rest : undefined };
      });
    }
  }

  return (
    <FormDialog
      cancelLabel={t("cancel")}
      isOpen
      title={t("contact.edit")}
      subtitle={t("visible")}
      submitLabel={t("save")}
      isSubmitting={busy}
      error={error || form.error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      {form.changes.length > 0 && <SavedChangesNotice changes={form.changes} />}
      <TextInput
        label={t("contact.email")}
        labelTooltip={t("contact.hint")}
        type="email"
        value={contactEmail}
        isOptional
        isDisabled={busy}
        onChange={(value) => {
          setContactEmail(value);
          if (problems.contactEmail) setProblems((current) => ({ ...current, contactEmail: undefined }));
        }}
        status={problems.contactEmail ? { type: "error", message: problems.contactEmail } : undefined}
      />
      <TextInput
        label={t("contact.privacy")}
        type="url"
        value={privacyUrl}
        isOptional
        isDisabled={busy}
        onChange={(value) => {
          setPrivacyUrl(value);
          if (problems.privacyUrl) setProblems((current) => ({ ...current, privacyUrl: undefined }));
        }}
        status={problems.privacyUrl ? { type: "error", message: problems.privacyUrl } : undefined}
      />
      {links.map((link, index) => {
        const linkProblem = problems.links?.[link.key];
        return (
          <Fragment key={link.key}>
            <TextInput
              label={t("contact.label", { index: formatCount(index + 1) })}
              value={link.label}
              isDisabled={busy}
              onChange={(label) => updateLink(link.key, { label })}
              status={linkProblem?.label ? { type: "error", message: linkProblem.label } : undefined}
            />
            <TextInput
              label={t("contact.address", { index: formatCount(index + 1) })}
              type="url"
              value={link.url}
              isDisabled={busy}
              onChange={(url) => updateLink(link.key, { url })}
              status={linkProblem?.url ? { type: "error", message: linkProblem.url } : undefined}
            />
            <Actions align="end">
              <Button
                label={t("remove")}
                variant="ghost"
                aria-label={t("contact.remove", { index: formatCount(index + 1) })}
                isDisabled={busy}
                onClick={() => setLinks((current) => current.filter((item) => item.key !== link.key))}
              />
            </Actions>
          </Fragment>
        );
      })}
      <Button
        label={t("contact.add")}
        variant="secondary"
        isDisabled={busy}
        onClick={() => {
          setLinks((current) => [...current, { key: nextKey, label: "", url: "" }]);
          setNextKey((key) => key + 1);
        }}
      />
    </FormDialog>
  );
}
