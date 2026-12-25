import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useQuery } from "@tanstack/react-query";
import type { ApiError, WorkspaceAccess } from "../api";
import {
  canUploadDocuments, DocumentVersionPickerFields, useDocumentVersionPicker,
  type DocumentPickerMode, type DocumentVersionChoice,
} from "../controls/DocumentVersionPicker";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import type { SavedField } from "../shared/savedChanges";
import { downloadHref } from "../evidence-documents/transport";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { useNewerRecord } from "../ui/forms/useNewerRecord";
import { TextLink } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { meets } from "../workspace-session/capabilities";
import { characterCount } from "./catalog";
import { DocumentField } from "./DocumentField";
import { formatInlineCount } from "./labels";
import { stakeholderQuery } from "./queries";
import {
  agreementKinds, knownMembers, memberRoles, stakeholderRoles, type Agreement, type PlainItem as Item, type PlainSectionName as SectionName,
  type Section,
} from "./sections";
import { dataSharedLabels, type DataShared, type Vendor } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

export function Stakeholder({ access, vendor, id }: { access: WorkspaceAccess; vendor: Vendor; id: string }) {
  const { t } = useTranslation("vendors");
  const known = knownMembers(access, vendor).find(member => member.id === id);
  const query = useQuery({
    ...stakeholderQuery(access, id),
    enabled: !known && meets(access, "contribution:own_controls"),
  });
  return <Person person={known ?? query.data ?? null} emptyLabel={t(query.isFetching ? "records.loading" : "records.unknown")} />;
}

/** The fields of any section's row, for the notice that names what a colleague changed. */
type Values = Partial<
  Agreement & Extract<Item, { description: string }> & Extract<Item, { purpose: string }> & Extract<Item, { memberId: string }>
>;

type Props = {
  section: SectionName;
  /** The section as last read; a refused save replaces it, and the form takes over what changed in its row. */
  base: Section;
  /** The row's place in `base`; one past the end for a row that is added. */
  index: number;
  access: WorkspaceAccess;
  vendor: Vendor;
  busy: boolean;
  error?: string;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
  onSave: (item: Item, requestId: string) => void;
};

/** The data of a new service while neither the vendor nor the person has said it; the form asks for it before saving. */
const NOT_CHOSEN = "" as DataShared;

export function SectionDrawer({ section, base, index, access, vendor, busy, error, onAccessChange, onClose, onSave }: Props) {
  const { t } = useTranslation("vendors");
  const people = knownMembers(access, vendor);
  const current = base.items[index] as Item | undefined;
  const available = stakeholderRoles.filter(role =>
    !base.items.some((item, i) => i !== index && "role" in item && item.role === role));
  const [initial] = useState<Item>(() => {
    if (current) return current;
    switch (section) {
      case "agreements": return { kind: "other", title: "" };
      case "services": return { name: "", description: "", dataShared: vendor.dataShared ?? NOT_CHOSEN };
      case "subprocessors": return { name: "", purpose: "", country: "" };
      case "stakeholders": return { role: available[0] ?? "business_owner", memberId: "" };
    }
  });
  const [row, setRow] = useState(initial);
  const request = useRef(createRequestId("vendor"));
  const fileId = useId();
  const [choice, setChoice] = useState<DocumentVersionChoice | null>(
    "file" in initial && initial.file ? { ...initial.file, title: t("records.file") } : null,
  );
  const [mode, setMode] = useState<DocumentPickerMode>();
  const picker = useDocumentVersionPicker(!!mode, access, onAccessChange, { initialMode: mode, choosesOwner: true });
  const pickerRef = useRef<HTMLDivElement>(null);
  const opened = useRef(false);
  useEffect(() => {
    if (mode) {
      opened.current = true;
      pickerRef.current?.focus();
    } else if (opened.current) document.getElementById(fileId)?.focus();
  }, [mode, fileId]);

  function change(next: Item) {
    request.current = createRequestId("vendor");
    setRow(next);
  }

  function attach(file: DocumentVersionChoice | null) {
    if (!("kind" in row)) return;
    setChoice(file);
    change({ ...row, file: file && { documentId: file.documentId, version: file.version } });
    setMode(undefined);
  }

  async function choose() {
    const file = picker.mode === "upload" ? await picker.uploadAndSelect() : picker.selectedChoice;
    if (file) attach(file);
  }

  const none = t("noneRecorded");
  const fields: Record<SectionName, SavedField<Values>[]> = {
    agreements: [
      { key: "title", label: t("records.title"), show: values => <bdi>{values.title}</bdi> },
      { key: "kind", label: t("records.kind"), show: values => values.kind && t(`records.${values.kind}`) },
      { key: "file", label: t("records.file"), show: ({ file }) => {
        if (!file) return none;
        const isChosen = choice?.documentId === file.documentId && choice.version === file.version;
        const label = t("version", { title: isChosen ? choice.title : t("records.file"), number: formatInlineCount(file.version) });
        return canUploadDocuments(access) ? <TextLink href={downloadHref(file.documentId, file.version)} download>{label}</TextLink> : label;
      } },
      { key: "signedOn", label: t("records.signed"), show: values => values.signedOn ? <DateText value={values.signedOn} /> : none },
      { key: "renewalOn", label: t("records.renewal"), show: values => values.renewalOn ? <DateText value={values.renewalOn} /> : none },
    ],
    services: [
      { key: "name", label: t("name"), show: values => <bdi>{values.name}</bdi> },
      { key: "description", label: t("serviceProvided"), isWhole: true, show: values => <WrittenText>{values.description ?? ""}</WrittenText> },
      { key: "dataShared", label: t("dataShared"), show: values => values.dataShared && dataSharedLabels[values.dataShared] },
    ],
    subprocessors: [
      { key: "name", label: t("name"), show: values => <bdi>{values.name}</bdi> },
      { key: "purpose", label: t("records.purpose"), isWhole: true, show: values => <WrittenText>{values.purpose ?? ""}</WrittenText> },
      { key: "country", label: t("country"), show: values => <bdi>{values.country}</bdi> },
    ],
    stakeholders: [
      { key: "role", label: t("records.role"), show: values => values.role && t(`records.${values.role}`) },
      { key: "memberId", label: t("records.member"), show: values => values.memberId ? <Stakeholder access={access} vendor={vendor} id={values.memberId} /> : none },
    ],
  };
  const newer = useNewerRecord<Values>({
    record: current && base,
    valuesOf: () => current ?? initial,
    draft: row,
    fields: fields[section],
    apply: merged => {
      change(merged as Item);
      setChoice(chosen => !merged.file ? null
        : chosen?.documentId === merged.file.documentId && chosen.version === merged.file.version ? chosen
          : { ...merged.file, title: t("records.file") });
    },
    isBusy: busy,
    hasError: !!error,
    resend: submit,
  });
  function submit() {
    newer.onSave();
    onSave(row, request.current);
  }

  const dirty = JSON.stringify(current ?? initial) !== JSON.stringify(row);
  const future = "kind" in row && row.signedOn && row.signedOn > new Date().toISOString().slice(0, 10);
  const reversed = "kind" in row && row.signedOn && row.renewalOn && row.renewalOn < row.signedOn;
  const limit = t("characterLimit", { number: formatInlineCount(TITLE_MAX) });
  const tooLong = (value: string) => characterCount(value.trim()) > TITLE_MAX;
  const required = t("records.required");
  const { showMissing, missingStatus } = useMissingInput(
    "kind" in row ? (!row.title.trim() ? ["title", required] : tooLong(row.title) ? ["title", limit]
      : future ? ["signed", t("records.future")] : reversed ? ["renewal", t("records.reversed")] : null)
      : "role" in row ? (!available.includes(row.role) ? ["role", t("records.roleTaken")] : !row.memberId ? ["member", required] : null)
        : !row.name.trim() ? ["name", required] : tooLong(row.name) ? ["name", limit]
          : "purpose" in row ? (!row.purpose.trim() ? ["purpose", required]
            : !row.country.trim() ? ["country", required] : tooLong(row.country) ? ["country", limit] : null)
            : !row.description.trim() ? ["description", required] : !row.dataShared ? ["dataShared", required] : null,
  );
  const title = t(`records.${section}.${current ? "edit" : "add"}`);
  const uploading = picker.mode === "upload";
  const unavailable = mode && picker.uploadUnavailable;
  const text = (field: "title" | "name" | "country", label: string, value: string, onChange: (value: string) => void) =>
    <TextInput label={label} value={value} onChange={onChange} isDisabled={busy}
      status={missingStatus(field) ?? (tooLong(value) ? { type: "error", message: limit } : undefined)} />;

  return (
    <FormDrawer size="wide" title={mode ? t(uploading ? "uploadFile" : "chooseDocument") : title}
      subtitle={current ? t("records.revision", { name: vendor.name, number: formatInlineCount(base.revision) }) : vendor.name}
      onClose={mode ? () => setMode(undefined) : onClose}
      isSubmitting={mode ? picker.uploading : busy} isDirty={mode ? picker.isDirty : dirty} isParentDirty={Boolean(mode) && dirty}
      cancelIsBack={Boolean(mode)}
      cancelLabel={mode ? t("back") : t("cancel")}
      submitLabel={unavailable ? undefined : mode ? t(uploading ? "uploadAndUse" : "useThisVersion")
        : current ? t("records.save") : title}
      isSubmitDisabled={mode ? picker.isSubmitDisabled : false}
      disabledReason={mode ? picker.disabledReason : current && !dirty ? t("changeRequired") : undefined}
      onMissing={mode ? picker.showMissing : showMissing}
      error={mode ? picker.uploadError ?? undefined : error}
      onSubmit={unavailable ? undefined : mode ? () => void choose() : submit}>
      {mode ? (
        <DocumentVersionPickerFields picker={picker} containerRef={pickerRef}>
          {t("records.pin")}
        </DocumentVersionPickerFields>
      ) : <>
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
      {"kind" in row ? (
        <>
          <FormSection title={t("records.agreement")}>
            {text("title", t("records.title"), row.title, title => change({ ...row, title }))}
            <Selector label={t("records.kind")} value={row.kind} isDisabled={busy}
              options={agreementKinds.map(value => ({ value, label: t(`records.${value}`) }))}
              onChange={kind => { if (kind) change({ ...row, kind: kind as typeof row.kind }); }} />
            {canUploadDocuments(access) && (
              <DocumentField id={fileId} label={t("records.file")} value={choice} isDisabled={busy}
                onChoose={() => setMode("existing")} onUpload={() => setMode("upload")} onClear={() => attach(null)} />
            )}
          </FormSection>
          <FormSection title={t("records.dates")} description={t("records.schedule")}>
            <FieldPair>
              <DateField label={t("records.signed")} isOptional isDisabled={busy} value={toDateValue(row.signedOn ?? "")}
                status={future ? { type: "error", message: t("records.future") } : undefined}
                onChange={date => change({ ...row, signedOn: date ?? null })} />
              <DateField label={t("records.renewal")} isOptional isDisabled={busy} value={toDateValue(row.renewalOn ?? "")}
                status={reversed ? { type: "error", message: t("records.reversed") } : undefined}
                onChange={date => change({ ...row, renewalOn: date ?? null })} />
            </FieldPair>
          </FormSection>
        </>
      ) : "role" in row ? (
        <FormSection title={t("records.responsibility")}>
          <Selector label={t("records.role")} status={missingStatus("role")} value={row.role} isDisabled={busy}
            options={(available.includes(row.role) ? available : [row.role, ...available]).map(value => ({ value, label: t(`records.${value}`) }))}
            onChange={role => { if (role) change({ ...row, role: role as typeof row.role }); }} />
          {meets(access, "contribution:own_controls") ? (
            <PersonPicker label={t("records.member")} status={missingStatus("member")} knownPeople={people} roles={memberRoles} access={access} isRequired isDisabled={busy}
              onAuthFailure={onAccessChange} value={row.memberId} onChange={memberId => change({ ...row, memberId })} />
          ) : (
            <PersonPicker label={t("records.member")} status={missingStatus("member")} isRequired isDisabled={busy}
              people={people.filter(person => person.active !== false).map(({ id, displayName }) => ({ memberId: id, displayName }))}
              value={row.memberId} onChange={memberId => change({ ...row, memberId })} />
          )}
        </FormSection>
      ) : (
        <FormSection title={t("purpose" in row ? "records.processor" : "service")}>
          {text("name", t("name"), row.name, name => change({ ...row, name }))}
          {"purpose" in row ? (
            <>
              <TextArea label={t("records.purpose")} status={missingStatus("purpose")} value={row.purpose} rows={3} maxLength={TEXT_MAX}
                isDisabled={busy} onChange={purpose => change({ ...row, purpose })} />
              {text("country", t("country"), row.country, country => change({ ...row, country }))}
            </>
          ) : (
            <>
              <TextArea label={t("serviceProvided")} status={missingStatus("description")} value={row.description} rows={3} maxLength={TEXT_MAX}
                isDisabled={busy} onChange={description => change({ ...row, description })} />
              <Selector label={t("dataShared")} status={missingStatus("dataShared")} value={row.dataShared} isDisabled={busy}
                options={Object.entries(dataSharedLabels).map(([value, label]) => ({ value, label }))}
                onChange={dataShared => { if (dataShared) change({ ...row, dataShared: dataShared as typeof row.dataShared }); }} />
            </>
          )}
        </FormSection>
      )}
      </>}
    </FormDrawer>
  );
}
