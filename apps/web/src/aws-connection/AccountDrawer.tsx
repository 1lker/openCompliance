import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { connectorText } from "../connectors/connectorText";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { clearFieldProblem, fieldStatus, useServerError, type FieldProblems } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ACCOUNT_NAME_MAX, ROLE_ARN_EXAMPLE } from "./constants";
import { saveAwsAccount, type AwsAccount, type AwsConnection } from "./transport";
import { SecretField } from "../ui/forms/SecretField";

type Field = "name" | "roleArn" | "externalId" | "regions";

/** The server checks the whole ARN again; this catches a pasted account ID or role name. */
const ROLE_ARN = /^arn:aws[a-z-]*:iam::\d{12}:role\/\S+$/;
const EXTERNAL_ID = /^[\w+=,.@:/-]{2,1224}$/;
const REGION = /^[a-z]{2}(-[a-z0-9]+)+-\d+$/;

function regionNames(value: string): string[] {
  return value.split(",").map((region) => region.trim()).filter(Boolean);
}

/** The field a refusal belongs to, or the form as a whole. */
function refusal(error: unknown, editing: boolean): { field?: Field; message: string } {
  switch (apiErrorCode(error)) {
    case "aws_account_already_connected":
      return { field: "roleArn", message: connectorText("providers.aws.accounts.alreadyConnected") };
    case "aws_account_name_taken":
      return { field: "name", message: connectorText("providers.aws.accounts.nameTaken") };
    case "aws_account_limit_reached":
      return { message: connectorText("providers.aws.accounts.limit") };
    case "aws_assume_role_failed":
      return { message: connectorText("providers.aws.accounts.roleRefused") };
    case "aws_account_mismatch":
      return { message: connectorText("providers.aws.theRoleBelongsToAnotherAWSAccount") };
    case "connector_disconnected":
      return { message: connectorText("providers.aws.awsIsDisconnected") };
    default:
      return { message: connectorText(editing ? "providers.aws.accounts.saveFailed" : "providers.aws.accounts.addFailed") };
  }
}

/**
 * DESIGN.md pattern 2 (form drawer): one more AWS account, read through its own read-only role. With `account` it changes
 * that one: its name, its role, the external ID, which stays when the field is left empty, and its Regions.
 */
export default function AccountDrawer({ access, account, onClose, onSaved }: {
  access: WorkspaceAccess;
  account?: AwsAccount;
  onClose: () => void;
  onSaved: (connection: AwsConnection) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [initial] = useState<Record<Field, string>>(() => ({
    name: account?.name ?? "", roleArn: account?.roleArn ?? "", externalId: "", regions: account?.regions.join(", ") ?? "",
  }));
  const [values, setValues] = useState<Record<Field, string>>(initial);
  const [problems, setProblems] = useState<FieldProblems<Field>>({});
  const [failure, setFailure] = useState("");
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);
  const serverError = useServerError(failure, problems);

  const adding = useMutation({
    mutationFn: () => saveAwsAccount(access, {
      ...(account && { accountId: account.accountId }),
      name: values.name.trim(),
      roleArn: values.roleArn.trim(),
      externalId: values.externalId.trim(),
      regions: regionNames(values.regions),
    }, withRequestTimeout(undefined, VERIFICATION_TIMEOUT_MS)),
    onSuccess: onSaved,
    onError: (error) => {
      if (isAuthError(error)) return;
      const { field, message } = refusal(error, account !== undefined);
      if (field) {
        setProblems({ [field]: message });
        setFocusInvalid((count) => count + 1);
      } else {
        setFailure(message);
      }
    },
  });

  function submit() {
    if (adding.isPending) return;
    const found: FieldProblems<Field> = {};
    const name = values.name.trim();
    if (!name || [...name].length > ACCOUNT_NAME_MAX || /\p{Cc}/u.test(name)) {
      found.name = t("providers.aws.accounts.nameInvalid", { limit: formatCount(ACCOUNT_NAME_MAX) });
    }
    if (!ROLE_ARN.test(values.roleArn.trim())) {
      found.roleArn = t("providers.aws.accounts.roleInvalid", { example: ROLE_ARN_EXAMPLE });
    }
    if (!EXTERNAL_ID.test(values.externalId.trim()) && !(account && values.externalId.trim() === "")) {
      found.externalId = t("providers.aws.accounts.externalIdInvalid");
    }
    if (!regionNames(values.regions).every((region) => REGION.test(region))) {
      found.regions = t("providers.aws.accounts.regionsInvalid");
    }
    setProblems(found);
    if (Object.keys(found).length > 0) {
      setFocusInvalid((count) => count + 1);
      return;
    }
    setFailure("");
    serverError.submitted();
    adding.mutate();
  }

  const field = (name: Field) => ({
    value: values[name],
    isDisabled: adding.isPending,
    status: fieldStatus(problems, name),
    onChange: (value: string) => {
      setValues((current) => ({ ...current, [name]: value }));
      setProblems((current) => clearFieldProblem(current, name));
    },
  });

  return (
    <FormDrawer
      title={t(account ? "providers.aws.accounts.edit" : "providers.aws.accounts.add")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t(account ? "providers.aws.accounts.save" : "providers.aws.accounts.add")}
      isSubmitting={adding.isPending}
      isDirty={(Object.keys(values) as Field[]).some((name) => values[name].trim() !== initial[name])}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={form}
    >
      <TextInput {...field("name")} hasAutoFocus label={t("providers.aws.accounts.name")}
        labelTooltip={t("providers.aws.accounts.nameHint")} />
      <TextInput {...field("roleArn")} label={t("connectors.fields.AWS_ROLE_ARN.label")}
        labelTooltip={t("providers.aws.accounts.roleHint")} />
      <SecretField {...field("externalId")} type="text" isSaved={account !== undefined} label={t("connectors.fields.AWS_EXTERNAL_ID.label")}
        labelTooltip={t("providers.aws.accounts.externalIdHint")} />
      <TextInput {...field("regions")} isOptional label={t("connectors.fields.AWS_REGIONS.label")}
        labelTooltip={t("providers.aws.accounts.regionsHint")} />
    </FormDrawer>
  );
}
