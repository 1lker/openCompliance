import { usePageGroups } from "../ui/layout/GroupedRegister";
import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { buildFrameworkOptions, useFrameworkReferenceLabels } from "../internal-audits/frameworks";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { isRecord } from "../shared/decoders";
import { createRequestId } from "../shared/requestId";
import { useIsNarrow } from "../ui/breakpoints";
import { DateField, toDateValue } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ActionLink, DividerRows, FormRow, InlineRow, Page, PageFailure, RowSection, RowSections, TimelineEntry,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { EmptyState } from "../ui/states";
import { EngagementPicker } from "./EngagementPicker";
import { engagementHref, isMember, isValidIsoDate } from "./helpers";
import { fetchJson } from "./http";
import { EngagementApiError } from "./types";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

type Plan = components["schemas"]["PlannedAudit"];
type Editor = { mode: "edit" | "link"; plan: Plan };
const path = "/api/audit-programme";

function isPlan(value: unknown): value is Plan {
  return isRecord(value) && typeof value.id === "string" && Number.isInteger(value.revision)
    && typeof value.framework === "string" && typeof value.scope === "string"
    && typeof value.auditType === "string" && isValidIsoDate(value.targetStart)
    && isValidIsoDate(value.targetEnd) && (value.engagementId == null || typeof value.engagementId === "string");
}

async function readProgramme(access: WorkspaceAccess, signal: AbortSignal) {
  const payload = await fetchJson(path, { signal });
  if (!isRecord(payload) || !isMember(payload.access) || !sameAccess(access, payload.access)
    || !Array.isArray(payload.audits) || !payload.audits.every(isPlan)) {
    throw new Error("Invalid audit programme");
  }
  return payload.audits;
}

function byStartYear(audits: Plan[]) {
  const years = new Map<string, Plan[]>();
  for (const plan of audits) {
    const year = plan.targetStart.slice(0, 4);
    const group = years.get(year) ?? [];
    group.push(plan);
    years.set(year, group);
  }
  return years;
}

export function AuditProgramme({ access, toolbar, onAccessChange }: {
  access: WorkspaceAccess;
  toolbar: ReactNode;
  onAccessChange: () => void;
}) {
  const { t } = useTranslation();
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const { groupOpen, toggle: toggleGroup } = usePageGroups(access, "audit-programme");
  const [editor, setEditor] = useState<Editor>();
  const { packs, formatCode } = useFrameworkReferenceLabels(access, true);
  const query = useQuery({
    queryKey: ["audit-programme", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => readProgramme(access, signal),
    retry: false,
  });
  const save = useMutation({
    mutationFn: async (audit: Plan) => {
      const body: components["schemas"]["SavePlannedAudit"] = {
        workspaceId: access.workspaceId, memberId: access.memberId, audit,
      };
      const result = await fetchJson(path, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      });
      if (!isPlan(result) || result.id !== audit.id) throw new Error("Invalid audit response");
    },
    onSuccess: () => {
      setEditor(undefined);
      toast.done(t("programme.saved"));
      void query.refetch();
    },
    onError: (error) => {
      if (error instanceof EngagementApiError && error.status === 409) void query.refetch();
    },
  });
  const failure = query.error ?? save.error;
  useEffect(() => {
    if (failure instanceof EngagementApiError && [401, 403].includes(failure.status)) onAccessChange();
  }, [failure, onAccessChange]);

  function open(next: Editor) {
    save.reset();
    setEditor(next);
  }

  const add = () => open({
    mode: "edit",
    plan: {
      id: createRequestId("plan"), revision: 0, framework: "", scope: "", auditType: "",
      targetStart: "", targetEnd: "", engagementId: null,
    },
  });
  return (
    <Page
      type="register"
      toolbar={toolbar}
      primaryAction={<Button data-create-action="true" variant="primary" label={t("programme.new")} onClick={add} />}
      overlays={editor && (
        <PlanDrawer
          editor={editor}
          access={access}
          frameworks={buildFrameworkOptions(packs, [editor.plan.framework])}
          onClose={() => setEditor(undefined)}
          onSave={save.mutate}
          saving={save.isPending}
          error={save.error instanceof EngagementApiError && save.error.status === 409
            ? t("programme.stale") : save.error ? t("programme.saveError") : undefined}
        />
      )}
    >
      {query.isError ? (
        <PageFailure kind="load" title={t("programme.loadError")} onRetry={() => void query.refetch()} />
      ) : !query.data ? (
        <DividerRowsSkeleton label={t("programme.loading")} rows={4} />
      ) : query.data.length === 0 ? (
        <EmptyState variant="first-use">{t("programme.empty")}</EmptyState>
      ) : (
        <RowSections>
          {Array.from(byStartYear(query.data), ([year, plans]) => (
            <RowSection key={year} label={year} count={plans.length}
              isOpen={groupOpen(year)} onOpenChange={(open) => toggleGroup(year, open)}>
              <DividerRows as="ol" aria-label={year}>
                {plans.map((plan) => {
                  const actions = (
                    <InlineRow>
                      {plan.engagementId ? (
                        <ActionLink label={t("programme.open")} href={engagementHref({ engagementId: plan.engagementId })} />
                      ) : (
                        <Button variant="ghost" label={t("programme.link")} onClick={() => open({ mode: "link", plan })} />
                      )}
                      <Button variant="ghost" label={t("programme.editAction")} onClick={() => open({ mode: "edit", plan })} />
                    </InlineRow>
                  );
                  return (
                    <TimelineEntry
                      key={plan.id}
                      title={plan.scope}
                      meta={[
                        <><DateText value={plan.targetStart} /> – <DateText value={plan.targetEnd} /></>,
                        formatCode(plan.framework), plan.auditType,
                      ]}
                      actions={narrow ? undefined : actions}
                    >
                      {narrow && actions}
                    </TimelineEntry>
                  );
                })}
              </DividerRows>
            </RowSection>
          ))}
        </RowSections>
      )}
    </Page>
  );
}

function PlanDrawer({ editor, access, frameworks, onClose, onSave, saving, error }: {
  editor: Editor;
  access: WorkspaceAccess;
  frameworks: { value: string; label: string }[];
  onClose: () => void;
  onSave: (plan: Plan) => void;
  saving: boolean;
  error?: string;
}) {
  const { t } = useTranslation();
  const [plan, setPlan] = useState(editor.plan);
  const update = (patch: Partial<Plan>) => setPlan((current) => ({ ...current, ...patch }));
  const linking = editor.mode === "link";
  const { showMissing, missingStatus } = useMissingInput(linking ? (plan.engagementId ? null : ["engagement", t("programme.choose")])
    : !plan.framework ? ["framework", t("programme.required")]
      : !plan.scope.trim() ? ["scope", t("programme.required")]
        : !plan.auditType.trim() ? ["type", t("programme.required")]
          : plan.auditType.length > 100 ? ["type", t("programme.typeLimit")]
            : !plan.targetStart ? ["start", t("programme.required")]
              : !plan.targetEnd ? ["end", t("programme.required")]
                : plan.targetEnd < plan.targetStart ? ["end", t("programme.order")] : null);
  return (
    <FormDrawer
      title={linking ? t("programme.link") : plan.revision ? t("programme.edit") : t("programme.new")}
      subtitle={linking ? plan.scope : undefined}
      size="wide"
      isDirty={plan !== editor.plan}
      isSubmitting={saving}
      onMissing={showMissing}
      error={error}
      submitLabel={linking ? t("programme.link") : t("programme.save")}
      cancelLabel={t("programme.cancel")}
      onClose={onClose}
      onSubmit={() => { onSave(plan); }}
    >
      {linking ? (
        <>
          <EngagementPicker access={access} selected={plan.engagementId} onChange={(engagementId) => update({ engagementId })} />
          <MissingNote status={missingStatus("engagement")} />
        </>
      ) : (
        <>
          <Selector label={t("programme.framework")} status={missingStatus("framework")} options={frameworks} value={plan.framework}
            onChange={(value) => update({ framework: value ?? "" })} />
          <TextArea rows={2} label={t("programme.scope")} status={missingStatus("scope")} value={plan.scope} maxLength={500}
            onChange={(scope) => update({ scope })} />
          <TextInput label={t("programme.type")} labelTooltip={t("programme.example")} value={plan.auditType}
            onChange={(auditType) => update({ auditType })}
            status={missingStatus("type") ?? (plan.auditType.length > 100 ? { type: "error", message: t("programme.typeLimit") } : undefined)} />
          <FormRow>
            <DateField label={t("programme.start")} status={missingStatus("start")} utcSuffix={false} value={toDateValue(plan.targetStart)}
              onChange={(value) => update({ targetStart: value ?? "" })} />
            <DateField label={t("programme.end")} status={missingStatus("end")} utcSuffix={false} value={toDateValue(plan.targetEnd)}
              onChange={(value) => update({ targetEnd: value ?? "" })} />
          </FormRow>
          {plan.engagementId && (
            <Button variant="secondary" label={t("programme.unlink")} onClick={() => update({ engagementId: null })} />
          )}
        </>
      )}
    </FormDrawer>
  );
}
