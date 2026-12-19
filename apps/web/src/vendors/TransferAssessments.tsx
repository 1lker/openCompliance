import { assessmentKeys } from "../assessments/keys";
import { formatInlineCount } from "./labels";
import { Button } from "@astryxdesign/core/Button";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { useActionToast } from "../ui/feedback";
import { Actions, CursorPagination, Facts, ListRow, PageFailure, Region, Rows } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { vendorKeys } from "./queries";
import { loadTransfers, recordTransfer, type Transfer, type TransferInput, type Vendor } from "./transport";
import { EmptyState } from "../ui/states";
import { TEXT_MAX } from "../shared/limits";

const narratives = ["description", "mechanism", "risks", "safeguards", "residualRisk"] as const;
type Props = {
  vendor: Vendor;
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
};

export function TransferAssessments({ vendor, access, onAccessChange }: Props) {
  const { t, i18n } = useTranslation();
  const client = useQueryClient();
  const [trail, setTrail] = useState<string[]>([]);
  const [selected, setSelected] = useState<Transfer>();
  const [editing, setEditing] = useState<Vendor>();
  const before = trail.at(-1);
  const key = [...vendorKeys.all(access), "transfers", vendor.id];
  const query = useQuery({
    queryKey: [...key, before],
    queryFn: ({ signal }) => loadTransfers(vendor.id, before, signal),
  });
  useEffect(() => {
    const error = query.error;
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
  }, [query.error, onAccessChange]);

  const names = new Intl.DisplayNames(i18n.language, { type: "region" });
  const country = (code: string) => names.of(code) ?? code;
  const data = query.data;
  const title = t("impact.title");
  const next = data?.nextBefore;
  return (
    <Region title={title}>
      {vendor.status !== "ended" && data && (
        <Actions><Button variant="secondary" label={t("impact.new")} onClick={() => setEditing(vendor)} /></Actions>
      )}
      {query.isError && (
        <PageFailure kind={data ? "refresh" : "load"} title={t("impact.failed")}
          isRetrying={query.isFetching} onRetry={query.refetch} />
      )}
      {query.isPending && <RegionSkeleton label={t("impact.loading")} rows={2} />}
      {data && (data.records.length === 0 ? <EmptyState variant="first-use">{t("impact.empty")}</EmptyState> : (
        <Rows aria-label={title}>
          {data.records.map(record => (
            <ListRow key={record.id} title={country(record.destination)}
              meta={t(`impact.${record.decision}`)} date={<DateText value={record.recordedAt} />}
              body={<WrittenText>{record.description}</WrittenText>}
              onActivate={() => setSelected(record)} />
          ))}
        </Rows>
      ))}
      {(next || trail.length > 0) && (
        <CursorPagination label={title} page={trail.length + 1} hasMore={!!next}
          isDisabled={query.isFetching} onChange={page => {
            if (page <= trail.length) setTrail(trail.slice(0, page - 1));
            else if (next) setTrail([...trail, next]);
          }} />
      )}
      {editing && data && (
        <TransferForm vendor={editing} access={access} onAccessChange={onAccessChange}
          destinations={data.destinations.map(value => ({ value, label: country(value) }))
            .sort((a, b) => a.label.localeCompare(b.label, i18n.language))}
          onClose={() => setEditing(undefined)}
          onSaved={() => {
            setEditing(undefined);
            setTrail([]);
            void client.invalidateQueries({ queryKey: assessmentKeys.pages(access, "transfer") });
            void client.invalidateQueries({ queryKey: key });
          }} />
      )}
      {selected && (
        <PeekPanel isOpen title={country(selected.destination)} onClose={() => setSelected(undefined)}
          subtitle={t("impact.revision", { number: formatInlineCount(selected.vendorRevision) })}>
          <PeekBlock>
            <Facts placement="peek" aria-label={title} items={[
              { label: t("impact.decision"), value: t(`impact.${selected.decision}`) },
              { label: t("impact.signer"), value: <Person person={selected.recordedBy} inline
                secondary={<DateText value={selected.recordedAt} />} /> },
              ...narratives.map(field => ({
                label: t(`impact.${field}`), value: <WrittenText>{selected[field]}</WrittenText>,
              })),
            ]} />
          </PeekBlock>
        </PeekPanel>
      )}
    </Region>
  );
}

function TransferForm({ access, vendor, onAccessChange, destinations, onClose, onSaved }: Props & {
  destinations: { value: string; label: string }[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useTranslation();
  const toast = useActionToast();
  const [draft, setDraft] = useState<Partial<TransferInput>>({});
  const [attempted, setAttempted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const request = useRef<string | null>(null);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  function change(fields: Partial<TransferInput>) {
    setDraft(current => ({ ...current, ...fields }));
    setError("");
    request.current = null;
  }

  function status(value?: string) {
    return attempted && !value?.trim() ? { type: "error" as const, message: t("impact.invalid") } : undefined;
  }

  async function submit() {
    if (controller.current) return;
    setAttempted(true);
    const { destination, decision, description, mechanism, risks, safeguards, residualRisk } = draft;
    if (!destination || !decision || !description?.trim() || !mechanism?.trim()
      || !risks?.trim() || !safeguards?.trim() || !residualRisk?.trim()) return;
    const abort = new AbortController();
    controller.current = abort;
    request.current ??= createRequestId("transfer");
    setBusy(true);
    try {
      await recordTransfer(access, vendor, request.current, {
        destination, decision, description, mechanism, risks, safeguards, residualRisk,
      }, abort.signal);
      if (abort.signal.aborted) return;
      toast.done(t("impact.saved"));
      onSaved();
    } catch (failure) {
      if (abort.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
      } else {
        setError(t(failure instanceof ApiError && failure.status === 409 ? "impact.stale" : "impact.savingFailed"));
      }
    } finally {
      controller.current = null;
      setBusy(false);
    }
  }

  const narrativeField = (field: typeof narratives[number]) => (
    <TextArea key={field} label={t(`impact.${field}`)} labelTooltip={t(`impact.${field}Hint`)}
      value={draft[field] ?? ""} rows={3} maxLength={TEXT_MAX} isDisabled={busy}
      onChange={value => change({ [field]: value })} status={status(draft[field])} />
  );

  return (
    <FormDrawer isOpen title={t("impact.form")} subtitle={vendor.name} size="wide" onClose={onClose}
      isDirty={Object.keys(draft).length > 0} isSubmitting={busy} error={error || undefined}
      submitLabel={t("impact.save")} onSubmit={() => void submit()}>
      <FormSection title={t("impact.sectionTransfer")}>
      <Selector label={t("impact.destination")} placeholder={t("impact.choose")} options={destinations}
        value={draft.destination ?? ""} onChange={value => change({ destination: value ?? "" })}
        status={status(draft.destination)} isDisabled={busy} />
      {narratives.slice(0, 2).map(narrativeField)}
      </FormSection>
      <FormSection title={t("impact.sectionAssessment")}>
      {narratives.slice(2).map(narrativeField)}
      </FormSection>
      <FormSection title={t("impact.sectionDecision")} description={t("impact.signHint")}>
      <RadioList label={t("impact.decision")} value={draft.decision ?? ""} isDisabled={busy}
        onChange={value => change({ decision: value as TransferInput["decision"] })} status={status(draft.decision)}>
        <RadioListItem value="proceed" label={t("impact.proceed")} />
        <RadioListItem value="suspend" label={t("impact.suspend")} />
      </RadioList>
      </FormSection>
    </FormDrawer>
  );
}
