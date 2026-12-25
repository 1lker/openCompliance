import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { asSentence, connectorCount, connectorText, searchText } from "../connectors/connectorText";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { clearFieldProblem, fieldStatus, useServerError, type FieldProblems } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";
import { ContentStack } from "../ui/layout";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, usePickerSelection, type PickerRecord } from "../ui/pickers/RecordPicker";
import { EmptyState } from "../ui/states/EmptyState";
import { Notice } from "../ui/states/Notice";
import { PageFailure } from "../ui/states/PageFailure";
import { areRegionsValid, isExternalIdValid, isRoleNameValid, regionNames } from "./accountFields";
import { nameList } from "./accounts";
import { ADDED_ACCOUNTS_MAX, ROLE_NAME_EXAMPLE } from "./constants";
import { awsConnectionKeys } from "./queries";
import {
  addFoundAwsAccounts,
  findAwsAccounts,
  type AwsAccountResult,
  type AwsConnection,
  type AwsOrganizationAccount,
} from "./transport";

type Field = "roleName" | "externalId" | "regions";
type Refusal = Exclude<AwsAccountResult["outcome"], "added">;

/** What the last press left out, in the names the list had then. */
type Refused = {
  added: number;
  total: number;
  reasons: { outcome: Refusal; names: string[] }[];
  /** Set when these accounts turned the schedule on. */
  interval: string | null;
};

/** In the order the banner names them: what the administrator can fix comes first. */
const REFUSALS: readonly Refusal[] = ["role_refused", "unavailable", "not_in_organization", "already_connected"];

/** The refusals a second press can settle; the others leave nothing to add. */
const RETRIABLE: ReadonlySet<AwsAccountResult["outcome"]> = new Set(["role_refused", "unavailable"]);

function refusalText(outcome: Refusal, names: string): string {
  switch (outcome) {
    case "role_refused":
      return connectorText("providers.aws.accounts.find.roleRefused", { names });
    case "unavailable":
      return connectorText("providers.aws.accounts.find.noAnswer", { names });
    case "not_in_organization":
      return connectorText("providers.aws.accounts.find.notListed", { names });
    case "already_connected":
      return connectorText("providers.aws.accounts.find.wasConnected", { names });
  }
}

/** Why the organization could not be listed, and what to do about it. */
function listProblem(error: unknown): { title: string; description: string } | null {
  switch (apiErrorCode(error)) {
    case "aws_organization_access_denied":
      return {
        title: connectorText("providers.aws.accounts.find.denied"),
        description: connectorText("providers.aws.accounts.find.deniedHint"),
      };
    case "aws_organization_unavailable":
      return {
        title: connectorText("providers.aws.accounts.find.unavailable"),
        description: connectorText("providers.aws.accounts.find.tryAgain"),
      };
    case "aws_assume_role_failed":
      return {
        title: connectorText("providers.aws.theRoleCouldNotBeAssumed"),
        description: connectorText("providers.aws.checkTheTrustedPrincipalTheExternalIDAnd"),
      };
    case "aws_account_mismatch":
      return {
        title: connectorText("providers.aws.theRoleBelongsToAnotherAWSAccount"),
        description: connectorText("providers.aws.theRoleBelongsToAnotherAWSAccountThan"),
      };
    default:
      return null;
  }
}

/** Why nothing was added. */
function addFailure(error: unknown): string {
  switch (apiErrorCode(error)) {
    case "aws_account_limit_reached":
      return connectorText("providers.aws.accounts.limit");
    case "aws_account_already_connected":
    case "aws_account_name_taken":
      return connectorText("providers.aws.accounts.find.changed");
    case "aws_organization_not_in_use":
      return connectorText("providers.aws.accounts.find.noOrganization");
    case "connector_disconnected":
      return connectorText("providers.aws.awsIsDisconnected");
    default: {
      const problem = listProblem(error);
      return problem ? `${asSentence(problem.title)} ${problem.description}` : connectorText("providers.aws.accounts.find.addFailed");
    }
  }
}

/**
 * DESIGN.md patterns 2 and 9 (form drawer, record picker): the accounts of the connection's AWS organization, of which
 * an administrator ticks the ones to read through the same role.
 */
export default function FindAccountsDrawer({ access, startedInterval, onClose, onConnection, onAdded }: {
  access: WorkspaceAccess;
  /** The interval of the schedule these accounts turned on, or null when it was on before or still is off. */
  startedInterval: (connection: AwsConnection) => string | null;
  onClose: () => void;
  /** Some accounts were added and the drawer stays open for the others. */
  onConnection: (connection: AwsConnection) => void;
  /** Every ticked account was added. */
  onAdded: (connection: AwsConnection, count: number) => void;
}) {
  const { t, i18n } = useTranslation("evidence-connectors");
  const [search, setSearch] = useState("");
  // The role's name is null until the person changes the one the server offers.
  const [values, setValues] = useState<{ roleName: string | null; externalId: string; regions: string }>({
    roleName: null, externalId: "", regions: "",
  });
  const [problems, setProblems] = useState<FieldProblems<Field>>({});
  const [failure, setFailure] = useState("");
  const [refused, setRefused] = useState<Refused | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const { selectedIds, setSelectedIds, toggleOne, toggleMany, removeKey } = usePickerSelection();
  const queryClient = useQueryClient();
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  // The button is far below the banner, which would otherwise appear out of sight.
  useEffect(() => {
    if (refused) form.current?.querySelector<HTMLElement>('[role="alert"]')?.scrollIntoView({ block: "center" });
  }, [refused]);
  const serverError = useServerError(failure, problems);

  // Read again at every opening, and never on its own while accounts are being ticked.
  const found = useQuery({
    queryKey: awsConnectionKeys.organizationAccounts(access),
    queryFn: ({ signal }) => findAwsAccounts(access, withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS)),
    gcTime: 0,
    staleTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
  const accounts = found.data?.accounts ?? [];
  const offeredRole = found.data?.roleName ?? null;
  const placesLeft = found.data?.placesLeft ?? 0;
  const roleName = values.roleName ?? offeredRole ?? "";

  const nameOf = (account: AwsOrganizationAccount) => account.name.trim() || account.accountId;
  /** The account's name, with its ID where the organization has the name twice. */
  const labelOf = (accountId: string) => {
    const account = accounts.find((item) => item.accountId === accountId);
    if (!account) return accountId;
    const name = nameOf(account);
    return accounts.some((other) => other !== account && nameOf(other) === name) ? `${name} (${accountId})` : name;
  };
  const addable = new Set(accounts.filter((account) => account.active && !account.connected).map((account) => account.accountId));
  // An account someone else added meanwhile leaves the choice with the next list.
  const chosen = selectedIds.filter((accountId) => addable.has(accountId));

  const adding = useMutation({
    mutationFn: () => addFoundAwsAccounts(access, {
      accountIds: chosen,
      roleName: roleName.trim(),
      ...(values.externalId.trim() ? { externalId: values.externalId.trim() } : {}),
      regions: regionNames(values.regions),
    }, withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS)),
    onSuccess: ({ results, connection }) => {
      const added = results.filter((result) => result.outcome === "added").length;
      if (added === results.length) {
        onAdded(connection, added);
        return;
      }
      setRefused({
        added,
        total: results.length,
        reasons: REFUSALS.flatMap((outcome) => {
          const names = results.filter((result) => result.outcome === outcome).map((result) => labelOf(result.accountId));
          return names.length > 0 ? [{ outcome, names }] : [];
        }),
        interval: startedInterval(connection),
      });
      setSelectedIds(results.filter((result) => RETRIABLE.has(result.outcome)).map((result) => result.accountId));
      onConnection(connection);
      void found.refetch();
    },
    onError: (error) => {
      if (isAuthError(error)) return;
      setFailure(addFailure(error));
      // The list may have changed since it was read, and a lost answer may have saved accounts. What is typed stays.
      void queryClient.invalidateQueries({ queryKey: awsConnectionKeys.connection(access), exact: true });
      void found.refetch();
    },
  });

  const { showMissing, missingStatus } = useMissingInput(
    found.data && chosen.length === 0 ? ["accounts", t("providers.aws.accounts.find.chooseOne")] : null,
  );

  function submit() {
    if (adding.isPending) return;
    const invalid: FieldProblems<Field> = {};
    if (!isRoleNameValid(roleName)) {
      invalid.roleName = t("providers.aws.accounts.find.roleNameInvalid", { example: ROLE_NAME_EXAMPLE });
    }
    if (!(offeredRole && !values.externalId.trim()) && !isExternalIdValid(values.externalId)) {
      invalid.externalId = t("providers.aws.accounts.externalIdInvalid");
    }
    if (!areRegionsValid(values.regions)) invalid.regions = t("providers.aws.accounts.regionsInvalid");
    setProblems(invalid);
    if (Object.keys(invalid).length > 0) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    setFailure("");
    setRefused(null);
    serverError.submitted();
    adding.mutate();
  }

  const field = (name: Field) => ({
    value: name === "roleName" ? roleName : values[name],
    isDisabled: adding.isPending,
    status: fieldStatus(problems, name),
    onChange: (value: string) => {
      setValues((current) => ({ ...current, [name]: value }));
      setProblems((current) => clearFieldProblem(current, name));
    },
  });

  const needle = searchText(search.trim(), i18n.language);
  const records: PickerRecord[] = accounts
    .filter((account) => searchText(`${account.name} ${account.accountId}`, i18n.language).includes(needle))
    .map((account) => {
      const title = nameOf(account);
      return {
        key: account.accountId,
        title,
        kind: "",
        reference: title === account.accountId ? undefined : account.accountId,
        disabledReason: account.connected
          ? t("providers.aws.accounts.find.alreadyAdded")
          : account.active ? undefined : t("providers.aws.accounts.find.inactive"),
      };
    });

  const isFull = found.data !== undefined && placesLeft === 0;
  const isListed = found.data !== undefined && !isFull && addable.size > 0;
  const isLoading = found.data === undefined && found.isFetching;
  const hasNoOrganization = apiErrorCode(found.error) === "aws_organization_not_in_use";
  const canSubmit = isLoading || isListed;

  let instead = null;
  if (isFull) {
    instead = (
      <Notice status="info" title={t("providers.aws.accounts.find.full", { limit: connectorCount(ADDED_ACCOUNTS_MAX) })}
        description={t("providers.aws.accounts.find.fullHint")} />
    );
  } else if (found.data && !isListed) {
    instead = (
      <EmptyState variant="first-use" placement="region" hint={t("providers.aws.accounts.find.noneLeftHint")}>
        {t("providers.aws.accounts.find.noneLeft")}
      </EmptyState>
    );
  } else if (!found.data && !isLoading) {
    const problem = listProblem(found.error);
    instead = hasNoOrganization ? (
      <EmptyState variant="first-use" placement="region" hint={t("providers.aws.accounts.find.noOrganizationHint")}>
        {t("providers.aws.accounts.find.noOrganization")}
      </EmptyState>
    ) : (
      <PageFailure
        kind="load"
        title={problem?.title ?? t("providers.aws.accounts.find.loadFailed")}
        description={problem?.description ?? t("providers.aws.accounts.find.tryAgain")}
        onRetry={() => void found.refetch()}
      />
    );
  }

  return (
    <FormDrawer
      title={t("providers.aws.accounts.find.title")}
      size="wide"
      onClose={onClose}
      onSubmit={canSubmit ? submit : undefined}
      submitLabel={t("providers.aws.accounts.find.submit")}
      cancelLabel={canSubmit ? undefined : t("shell-home:dialog.close")}
      isSubmitting={adding.isPending}
      isSubmitDisabled={isLoading}
      onMissing={showMissing}
      isDirty={canSubmit && (chosen.length > 0 || roleName !== (offeredRole ?? "")
        || values.externalId.trim() !== "" || values.regions.trim() !== "")}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={form}
    >
      {refused && (
        <Notice
          status="error"
          title={refused.added > 0
            ? t("providers.aws.accounts.find.someAdded", { amount: connectorCount(refused.added), total: connectorCount(refused.total) })
            : t("providers.aws.accounts.find.noneAdded")}
        >
          <ContentStack>
            {refused.reasons.map(({ outcome, names }) => (
              <Text key={outcome} as="p">{refusalText(outcome, nameList(names))}</Text>
            ))}
            {refused.interval && <Text as="p">{t("providers.aws.accounts.find.scheduled", { interval: refused.interval })}</Text>}
          </ContentStack>
        </Notice>
      )}
      {instead ?? (
        <FormSection title={t("providers.aws.accounts.find.list")}>
          <RecordPicker
            label={t("providers.aws.accounts.title")}
            columns={{ record: t("providers.common.account"), result: null, date: null }}
            records={records}
            selectedKeys={new Set(chosen)}
            count={chosen.length}
            limit={isListed ? placesLeft : undefined}
            onToggle={toggleOne}
            onToggleAll={toggleMany}
            search={search}
            onSearch={setSearch}
            liveSearch
            searchLabel={t("providers.aws.accounts.find.search")}
            loading={isLoading}
            hasMore={false}
            loadingMore={false}
            onLoadMore={() => undefined}
            isDisabled={adding.isPending}
            emptyText={t("providers.aws.accounts.find.noneLeft")}
            noMatchText={t("providers.aws.accounts.find.noMatch")}
          />
          <MissingNote status={missingStatus("accounts")} />
        </FormSection>
      )}
      {isListed && (
        <FormSection title={t("providers.common.access")}>
          <TextInput {...field("roleName")} label={t("providers.aws.accounts.find.roleName")}
            labelTooltip={t("providers.aws.accounts.find.roleNameHint")} />
          <TextInput {...field("externalId")} isOptional={offeredRole !== null} label={t("connectors.fields.AWS_EXTERNAL_ID.label")}
            labelTooltip={offeredRole === null ? t("providers.aws.accounts.externalIdHint") : t("providers.aws.accounts.find.externalIdHint")} />
          <TextInput {...field("regions")} isOptional label={t("connectors.fields.AWS_REGIONS.label")}
            labelTooltip={t("providers.aws.accounts.regionsHint")} />
        </FormSection>
      )}
      {isListed && (
        <FormDrawerFooterContent>
          <SelectionTray
            items={chosen.map((accountId) => ({ key: accountId, label: labelOf(accountId), onRemove: () => removeKey(accountId) }))}
            count={chosen.length}
            limit={placesLeft}
            isDisabled={adding.isPending}
          />
        </FormDrawerFooterContent>
      )}
    </FormDrawer>
  );
}
