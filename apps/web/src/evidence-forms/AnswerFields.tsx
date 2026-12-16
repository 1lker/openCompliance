import { formatNumber } from "../i18n";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useState } from "react";
import type { Answers, Kind, ReviewRow } from "./transport";

type DraftRow = Omit<ReviewRow, "decision"> & { key: number; decision: ReviewRow["decision"] | "" };
export const emptyRow = (key: number): DraftRow => ({ key, account: "", system: "", role: "", permissions: "", decision: "" });

type Draft = {
  kind: Kind;
  na: boolean;
  values: Record<string, string>;
  rows: DraftRow[];
};

export function answersFor({ kind, na, values, rows }: Draft): Answers | null {
  const get = (key: string) => values[key]?.trim() ?? "";
  const short = (value: string) => value.trim().length > 0 && value.trim().length <= 200;
  if (na) return get("reason") ? { kind: "not_applicable", form: kind, reason: get("reason") } : null;
  switch (kind) {
    case "board_minutes": {
      const minutes = { attendees: get("attendees"), agenda: get("agenda"), decisions: get("decisions"), actions: get("actions") };
      return Object.values(minutes).every(Boolean) ? { kind, ...minutes } : null;
    }
    case "incident_tabletop": {
      const exercise = { scenario: get("scenario"), participants: get("participants"), response: get("response"),
        findings: get("findings"), actions: get("actions") };
      return Object.values(exercise).every(Boolean) ? { kind, ...exercise } : null;
    }
    case "access_request": {
      const request = { requester: get("requester"), system: get("system"), role: get("role"),
        justification: get("justification"), approver: get("approver") };
      if (![request.requester, request.system, request.role, request.approver].every(short)) return null;
      const decision = get("decision");
      if (decision !== "approved" && decision !== "denied") return null;
      return Object.values(request).every(Boolean) ? { kind, ...request, decision } : null;
    }
    case "access_review": {
      const entries: ReviewRow[] = [];
      for (const { account, system, role, permissions, decision } of rows) {
        if (![account, system, role, permissions].every(short) || !decision) return null;
        entries.push({ account: account.trim(), system: system.trim(), role: role.trim(), permissions: permissions.trim(), decision });
      }
      return short(get("reviewer")) && entries.length ? { kind, reviewer: get("reviewer"), rows: entries } : null;
    }
  }
}

function RequiredText({ label, value, onChange, submitted, busy, long = false }: {
  label: string; value: string; onChange: (next: string) => void; submitted: boolean; busy: boolean; long?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [blurred, setBlurred] = useState(false);
  const problem = !long && value.trim().length > 200 ? t("evidence.useAtMost200Characters")
    : (submitted || blurred) && !value.trim() ? t("evidence.enterAValue") : undefined;
  const props = {
    label, value, onChange, isDisabled: busy, isRequired: true, onBlur: () => setBlurred(true),
    status: problem ? { type: "error" as const, message: problem } : undefined,
  };
  return long ? <TextArea {...props} rows={3} maxLength={4000} /> : <TextInput {...props} />;
}

export function AnswerFields({ kind, na, values, rows, setValues, setRows, submitted, busy }: Draft & {
  setValues: (values: Record<string, string>) => void;
  setRows: (rows: DraftRow[]) => void;
  submitted: boolean;
  busy: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const field = (key: string, label: string, long = true) => (
    <RequiredText key={key} label={label} long={long} busy={busy} submitted={submitted}
      value={values[key] ?? ""} onChange={(value) => setValues({ ...values, [key]: value })} />
  );
  const missing = { type: "error" as const, message: t("evidence.chooseADecision") };
  if (na) return field("reason", t("evidence.whyIsThisFormNotApplicable"));
  switch (kind) {
    case "board_minutes":
      return (
        <>
          {field("attendees", t("evidence.attendees"))}
          {field("agenda", t("evidence.agendaAndDiscussion"))}
          {field("decisions", t("evidence.decisionsAndVotes"))}
          {field("actions", t("evidence.followUpActionsAndOwners"))}
        </>
      );
    case "incident_tabletop":
      return (
        <>
          {field("scenario", t("evidence.scenarioAndObjectives"))}
          {field("participants", t("evidence.participantsAndRoles"))}
          {field("response", t("evidence.responseStepsTaken"))}
          {field("findings", t("evidence.findingsAndGaps"))}
          {field("actions", t("evidence.followUpActionsAndOwners"))}
        </>
      );
    case "access_request":
      return (
        <>
          {field("requester", t("evidence.requestedFor"), false)}
          {field("system", t("evidence.systemOrResource"), false)}
          {field("role", t("evidence.requestedRoleOrPermissions"), false)}
          {field("justification", t("evidence.businessJustification"))}
          {field("approver", t("evidence.approver"), false)}
          <Selector hasClear label={t("evidence.decision")} value={values.decision ?? null} isDisabled={busy}
            options={[{ label: t("evidence.approved"), value: "approved" }, { label: t("evidence.denied"), value: "denied" }]}
            status={submitted && !values.decision ? missing : undefined}
            onChange={(decision) => { setValues({ ...values, decision: decision ?? "" }); }} />
        </>
      );
    case "access_review":
      return (
        <>
          {field("reviewer", t("evidence.reviewer"), false)}
          {rows.map((row, index) => {
            const update = (patch: Partial<DraftRow>) => setRows(rows.map((item) => item.key === row.key ? { ...item, ...patch } : item));
            const entry = (key: "account" | "system" | "role" | "permissions", label: string) => (
              <RequiredText label={t("evidence.row", { label, row: formatNumber(index + 1) })} value={row[key]} busy={busy} submitted={submitted}
                onChange={(value) => update({ [key]: value })} />
            );
            return (
              <Fragment key={row.key}>
                {entry("account", t("evidence.accountOrGroup"))}
                {entry("system", t("evidence.system"))}
                {entry("role", t("evidence.role"))}
                {entry("permissions", t("evidence.permissions"))}
                <Selector hasClear label={t("evidence.reviewDecision", { row: formatNumber(index + 1) })} value={row.decision || null} isDisabled={busy}
                  options={[{ label: t("evidence.keep"), value: "keep" }, { label: t("evidence.change"), value: "change" }, { label: t("evidence.revoke"), value: "revoke" }]}
                  status={submitted && !row.decision ? missing : undefined}
                  onChange={(decision) => {
                    if (decision === null) update({ decision: "" });
                    else if (decision === "keep" || decision === "change" || decision === "revoke") update({ decision });
                  }} />
                {rows.length > 1 && <Button label={t("evidence.removeRow", { row: formatNumber(index + 1) })} variant="ghost" isDisabled={busy}
                  onClick={() => setRows(rows.filter((item) => item.key !== row.key))} />}
              </Fragment>
            );
          })}
          {rows.length < 50 && <Button label={t("evidence.addRow")} variant="secondary" isDisabled={busy}
            onClick={() => setRows([...rows, emptyRow((rows.at(-1)?.key ?? 0) + 1)])} />}
        </>
      );
  }
}
