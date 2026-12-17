import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import { listAssignmentMembers } from "../assignment-members/transport";
import { canUploadDocuments } from "../controls/DocumentVersionPicker";
import { downloadHref } from "../evidence-documents/transport";
import { myWorkQueuesListing } from "../my-work/queries";
import { sameMemberScope } from "../shared/access";
import { createRequestId } from "../shared/requestId";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, ListRow, PageFailure, Region, Rows, TextLink, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { EmptyState } from "../ui/states/EmptyState";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { meets } from "../workspace-session/capabilities";
import { SectionDrawer } from "./SectionDrawer";
import { formatInlineCount } from "./labels";
import { vendorKeys, vendorSectionQuery } from "./queries";
import { memberRoles, stakeholderRoles, vendorSection, type Item, type Section, type SectionName } from "./sections";
import { dataSharedLabels, type Vendor } from "./transport";


function Stakeholder({ access, id }: { access: WorkspaceAccess; id: string }) {
  const { t } = useTranslation("vendors");
  const query = useQuery({
    queryKey: [...vendorKeys.all(access), "stakeholder", id],
    enabled: meets(access, "contribution:own_controls"),
    queryFn: async ({ signal }) => {
      const pages = await Promise.all(memberRoles.map(role => listAssignmentMembers({
        workspaceId: access.workspaceId, memberId: access.memberId, prefix: id, role,
      }, signal)));
      if (pages.some(page => !sameMemberScope(access, page.access))) throw new ApiError(403);
      const member = pages.flatMap(page => page.members ?? []).find(person => person.memberId === id);
      return member ? { id, displayName: member.displayName } : null;
    },
  });
  return <Person person={query.data ?? null} emptyLabel={t(query.isFetching ? "records.loading" : "records.unknown")} />;
}

function rowFacts(row: Item, access: WorkspaceAccess) {
  if ("description" in row) return {
    meta: dataSharedLabels[row.dataShared], body: <WrittenText>{row.description}</WrittenText>,
  };
  if ("purpose" in row) return { meta: row.country, body: <WrittenText>{row.purpose}</WrittenText> };
  if ("memberId" in row) return { body: <Stakeholder access={access} id={row.memberId} /> };
  return { body: <AgreementFacts row={row} access={access} /> };
}

function AgreementFacts({ row, access }: { row: Extract<Item, { kind: string }>; access: WorkspaceAccess }) {
  const { t } = useTranslation("vendors");
  const file = row.file;
  const label = file && t("version", { title: t("records.file"), number: formatInlineCount(file.version) });
  return (
    <TightStack>
      <InlineFacts items={[
        t(`records.${row.kind}`),
        ...(row.signedOn ? [<>{t("records.signed")} <DateText value={row.signedOn} /></>] : []),
        ...(file ? [canUploadDocuments(access)
          ? <TextLink href={downloadHref(file.documentId, file.version)} download>{label}</TextLink> : label] : []),
      ]} />
      <DueText state="none" prefix={t("records.renewal")} date={row.renewalOn ?? null} noDateText={t("records.noRenewal")} />
    </TightStack>
  );
}

type Props = {
  access: WorkspaceAccess;
  vendor: Vendor;
  section: SectionName;
  onAccessChange: (error?: ApiError) => void;
};

// Rows have no IDs. Keep their original positions and revision together across background reads.
type Action = { base: Section; index: number; remove: boolean; requestId: string };

export function VendorSection({ access, vendor, section, onAccessChange }: Props) {
  const { t } = useTranslation("vendors");
  const client = useQueryClient();
  const toast = useActionToast();
  const [action, setAction] = useState<Action>();
  const query = useQuery(vendorSectionQuery(access, vendor.id, section));
  const key = vendorKeys.section(access, vendor.id, section);
  const save = useMutation({
    mutationFn: ({ base, index, requestId, item }: Action & { item?: Item }) => {
      const items: Item[] = [...base.items];
      if (!item) items.splice(index, 1);
      else items[index] = item;
      return vendorSection(access, vendor.id, section, new AbortController().signal, {
        expectedRevision: base.revision, requestId, items,
      });
    },
    onSuccess: async (updated, { base }) => {
      await client.cancelQueries({ queryKey: key, exact: true });
      client.setQueryData<Section>(key, current => current && current.revision > updated.revision ? current : updated);
      if (section === "agreements" && [...base.items, ...updated.items].some(row => "renewalOn" in row && row.renewalOn)) {
        void client.invalidateQueries(myWorkQueuesListing(access, ["vendor_agreement_renewal"]));
      }
      setAction(undefined);
      toast.done(t(`records.${section}.saved`));
    },
    onError: error => {
      if (error instanceof ApiError && error.status === 409) void query.refetch();
    },
  });
  const title = t(`records.${section}.title`);
  const data = query.data;
  if (query.isPending) return <RegionSkeleton label={title} rows={3} />;
  const failure = <PageFailure kind={data ? "refresh" : "load"} title={t("records.failed")}
    onRetry={query.refetch} isRetrying={query.isFetching} />;
  if (!data || (query.error instanceof ApiError && [401, 403, 404].includes(query.error.status))) return failure;
  const editable = vendor.status !== "ended";
  const canAdd = editable && data.items.length < (section === "stakeholders" ? stakeholderRoles.length : 100)
    && (section !== "stakeholders" || meets(access, "contribution:own_controls"));
  function open(base: Section, index: number, remove = false) {
    save.reset();
    setAction({ base, index, remove, requestId: createRequestId("vendor") });
  }
  const add = canAdd ? <Button variant="secondary" label={t(`records.${section}.add`)}
    onClick={() => open(data, data.items.length)} /> : undefined;
  const name = (row: Item) => "role" in row ? t(`records.${row.role}`) : "title" in row ? row.title : row.name;
  const rows = data.items.map((row, index) => ({ row, index }));
  if (section === "agreements") {
    const due = (row: Item) => "renewalOn" in row && row.renewalOn ? row.renewalOn : "z";
    rows.sort((a, b) => due(a.row).localeCompare(due(b.row)));
  }
  const close = () => setAction(undefined);
  const error = save.isError ? t(save.error instanceof ApiError && save.error.status === 409
    ? "records.conflict" : "writeFailed") : undefined;
  return (
    <>
      {query.isError && failure}
      {rows.length === 0 ? (
        <EmptyState variant="first-use" hint={t(`records.${section}.hint`)} action={add}>
          {t(`records.${section}.empty`)}
        </EmptyState>
      ) : (
        <Region title={title} actions={add}>
          <Rows aria-label={title}>
            {rows.map(({ row, index }) => (
              <ListRow key={index} title={name(row)} {...rowFacts(row, access)}
                menu={editable ? <MoreMenu label={t("moreActions", { name: name(row) })} alignment="end" items={[
                  { label: t(`records.${section}.edit`), onClick: () => open(data, index) },
                  { label: t("remove"), variant: "destructive", onClick: () => open(data, index, true) },
                ]} /> : undefined} />
            ))}
          </Rows>
        </Region>
      )}
      {editable && action && (action.remove ? (
        <ConfirmDialog title={t("records.confirm", { name: name(action.base.items[action.index]) })}
          description={t(section === "agreements" ? "records.removeAgreement" : "records.removeRow", { name: vendor.name })}
          actionLabel={t("remove")} actionVariant="destructive" cancelLabel={t("cancel")}
          isBusy={save.isPending} error={error} onClose={close} onConfirm={() => save.mutate(action)} />
      ) : (
        <SectionDrawer section={section} access={access} vendor={vendor} base={action.base} index={action.index}
          onAccessChange={onAccessChange} onClose={close} busy={save.isPending} error={error}
          onSave={(item, requestId) => save.mutate({ ...action, item, requestId })} />
      ))}
    </>
  );
}
