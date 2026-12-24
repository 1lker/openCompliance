import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { listAssets } from "../assets/transport";
import { ControlScopeError } from "../controls/transport";
import { listPolicies } from "../policies/transport";
import { listProcessingActivities } from "../processing-activities/transport";
import { listRisks } from "../risk-register/transport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, type ApiError } from "../shared/apiError";
import { LINKED_ITEMS_MAX } from "../shared/limits";
import { ControlPicker } from "../ui/pickers/ControlPicker";
import { SearchPicker } from "../ui/pickers/SearchPicker";
import { listVendors } from "../vendors/transport";
import type { Kind, LinkGroup, Named, Revision } from "./api";

export function initialLinks(record: Revision | null): Record<LinkGroup, Named[]> {
  return {
    assets: record?.kind === "process" ? record.links : [],
    controls: record?.kind === "obligation" ? record.links : record?.related.controls ?? [],
    risks: record?.kind === "ai_system" ? record.links : record?.related.risks ?? [],
    activities: record?.related.activities ?? [],
    policies: record?.related.policies ?? [],
    vendors: record?.related.vendors ?? [],
  };
}

async function search(kind: Exclude<LinkGroup, "controls">, access: WorkspaceAccess, q: string, signal: AbortSignal) {
  switch (kind) {
    case "assets": {
      const page = await listAssets(access, { q, source: null, kind: null, type: null, account: null, region: null, state: "active", attention: null, page: 1 }, signal);
      return { items: page.assets.map(({ id, name }) => ({ id, title: name })), hasMore: page.matching > page.assets.length };
    }
    case "risks": return listRisks(access, null, signal, q);
    case "policies": {
      const page = await listPolicies(access, null, signal, q);
      return { items: page.items, hasMore: Boolean(page.nextBefore) };
    }
    case "vendors": {
      const page = await listVendors({ view: "all", search: q }, null, signal);
      if (!sameMemberScope(access, page.access)) throw new ControlScopeError();
      return { items: page.vendors.map(({ id, name }) => ({ id, title: name })), hasMore: Boolean(page.nextBefore) };
    }
    case "activities": {
      const page = await listProcessingActivities(access, { q }, 1, signal);
      return { items: page.activities.map(({ id, name }) => ({ id, title: name })), hasMore: Boolean(page.nextBefore) };
    }
  }
}

const option = ({ id, title }: Named) => ({ id, label: title });

export function RelatedFields({ access, busy, links, kind, personal, contractual, onChange, onAccessChange }: {
  access: WorkspaceAccess; busy: boolean; links: Record<LinkGroup, Named[]>;
  kind: Kind; personal: boolean; contractual: boolean;
  onChange: (links: Record<LinkGroup, Named[]>) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const ai = kind === "ai_system";
  const process = kind === "process";
  const picker = (key: LinkGroup) => ({
    access, isOptional: true, isDisabled: busy,
    status: links[key].length > LINKED_ITEMS_MAX ? { type: "error" as const, message: t("limit") } : undefined,
    onAccessError: (error: unknown) => { if (isAuthError(error)) onAccessChange(error); },
  });
  function field(key: Exclude<LinkGroup, "controls">) {
    const props = {
      ...picker(key), label: key === "risks" ? t("risks") : key === "assets" ? g("process.systems") : g(key), toItem: option,
      search: (scope: WorkspaceAccess, q: string, signal: AbortSignal) => search(key, scope, q, signal),
      words: { placeholder: g("pick"), emptyList: g("pickEmpty"), noMatch: g("pickNone"),
        moreMatch: g("pickMore"), loadFailed: g("pickFailure") },
    };
    if (key === "vendors" && ai) return (
      <SearchPicker<Named> {...props} label={g("vendor")} value={links.vendors[0] ? option(links.vendors[0]) : null}
        onChange={vendor => onChange({ ...links, vendors: vendor ? [vendor] : [] })} />
    );
    return <SearchPicker<Named> {...props} isMultiple value={links[key].map(option)}
      onChange={items => onChange({ ...links, [key]: items.map(({ id, label }) => ({ id, title: label })) })} />;
  }
  if (process) return <>{field("assets")}{field("vendors")}{field("risks")}</>;
  return <>
    <ControlPicker {...picker("controls")} isMultiple label={t("controls")} value={links.controls}
      onChange={controls => onChange({ ...links, controls })} />
    {field("risks")}
    {!ai && field("policies")}
    {(ai || contractual) && field("vendors")}
    {ai && personal && field("activities")}
  </>;
}
