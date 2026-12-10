import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { Fragment, type ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  ANTIMALWARE_POLICY_RULE_ID,
  DEFENDER_PROTECTION_RULE_ID,
  DEFENDER_TAMPER_RULE_ID,
  DISK_ENCRYPTION_RULE_ID,
  parameterLabel,
  type DataFailure,
} from "./intuneMeta";
import type { IntuneConnection, IntuneCredentialSource, IntuneRunFailure } from "./transport";

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

function failureNotice(
  failure: IntuneRunFailure,
  credentialSource: IntuneCredentialSource | null,
): { title: string; description: ReactNode } {
  switch (failure) {
    case "unreadable":
      return {
        title: "The Microsoft Intune credential file could not be read",
        description: credentialSource === "client_secret" ? (
          <>
            Nothing was read from Microsoft Graph. Check that{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE" /> names a readable file holding the app
            secret, then run again.
          </>
        ) : credentialSource === "client_certificate" ? (
          <>
            Nothing was read from Microsoft Graph. Check that{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" /> names a readable PEM file, then run
            again.
          </>
        ) : (
          <>
            Nothing was read from Microsoft Graph. Check that{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE" /> or{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" /> names a readable credential file, then
            run again.
          </>
        ),
      };
    case "not_rsa_key":
      return {
        title: "The certificate's private key is not an RSA key",
        description: (
          <>
            Nothing was read from Microsoft Graph. Microsoft&apos;s certificate sign-in requires an RSA private key:
            replace the PEM file at <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" /> with an RSA
            certificate and key, then run again.
          </>
        ),
      };
    case "refused":
      return {
        title: "Microsoft Entra ID refused the Intune app credential",
        description: "Nothing was read from Microsoft Graph. The client secret or certificate may have expired or been revoked: rotate the credential and run again.",
      };
    case "unavailable":
      return {
        title: "Microsoft Graph could not be reached",
        description: "Nothing was read from Microsoft Graph. Run again; connection health shows when Microsoft Graph answers.",
      };
  }
}

function joinNodes(nodes: readonly ReactNode[]): ReactNode {
  return nodes.map((node, index) => (
    <Fragment key={index}>
      {index > 0 && (index === nodes.length - 1 ? (nodes.length > 2 ? ", and " : " and ") : ", ")}
      {node}
    </Fragment>
  ));
}

/**
 * The single prioritized notice shown above the connection facts strip:
 * refresh/catalog failures, disconnected state, run authentication failure, missing permissions,
 * missing operator parameters, missing compliance policy IDs, or partial read.
 */
export default function IntuneNotice({ connection, dataFailure }: {
  connection: IntuneConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Microsoft Intune data could not be refreshed and the tests catalog could not be loaded"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <Banner
          status="warning"
          role="status"
          title="Microsoft Intune data and the tests catalog could not be refreshed"
          description={loadedAt ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</> : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Microsoft Intune data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The tests catalog could not be refreshed"
          description={dataFailure.testsLoadedAt
            ? <>Showing test results loaded at <DateText value={dataFailure.testsLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="The tests catalog could not be loaded"
          description="Check links and catalog status for Microsoft Intune tests could not be loaded. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Microsoft Intune is disconnected"
        description={(
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect Microsoft Intune on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run checks again.
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = failureNotice(run.failure, connection.credentialSource);
    return <Banner status="error" role="alert" title={notice.title} description={notice.description} />;
  }

  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`Microsoft Graph refused ${listFormat.format(missingPermissions)}`}
        description="Microsoft returns the same refusal for a missing application permission and a missing standalone Intune licence. Checks needing it stay insufficient evidence until an administrator grants admin consent and confirms an active Microsoft Intune licence."
      />
    );
  }

  if (run) {
    const missingByRule = [
      {
        ruleId: DISK_ENCRYPTION_RULE_ID,
        label: "Disk encryption settings",
        params: run.diskEncryption.missingParameters,
      },
      {
        ruleId: ANTIMALWARE_POLICY_RULE_ID,
        label: "Anti-malware policy settings",
        params: run.antimalwarePolicy.missingParameters,
      },
      {
        ruleId: DEFENDER_PROTECTION_RULE_ID,
        label: "Defender protection state settings",
        params: run.defenderProtectionState.missingParameters,
      },
      ...(run.defenderTamperProtection ? [{
        ruleId: DEFENDER_TAMPER_RULE_ID,
        label: "Defender Tamper Protection settings",
        params: run.defenderTamperProtection.missingParameters,
      }] : []),
    ].filter((item) => item.params.length > 0);

    if (missingByRule.length > 0) {
      const uniqueNames = [...new Set(missingByRule.flatMap((item) => item.params.map(parameterLabel)))];
      const links = missingByRule.map((item) => (
        <Link key={item.ruleId} href={testRecordHref(item.ruleId, "settings")} hasUnderline>{item.label}</Link>
      ));
      return (
        <Banner
          status="warning"
          role="status"
          title={`${listFormat.format(uniqueNames)} not set`}
          description={(
            <>
              Devices stay undecided and affected checks stay insufficient evidence until an operator sets each
              parameter in {joinNodes(links)}.
            </>
          )}
        />
      );
    }

    const { missingPolicyIds } = run.antimalwarePolicy;
    if (missingPolicyIds.length > 0) {
      const policyCodes = missingPolicyIds.map((id) => (
        <Code key={id} size="inherit"><BreakAtSeparators value={id} /></Code>
      ));
      return (
        <Banner
          status="warning"
          role="status"
          title={missingPolicyIds.length === 1
            ? "A selected anti-malware compliance policy was not found"
            : "Selected anti-malware compliance policies were not found"}
          description={(
            <>
              Microsoft Graph did not return {joinNodes(policyCodes)}. Update the selection in{" "}
              <Link href={testRecordHref(ANTIMALWARE_POLICY_RULE_ID, "settings")} hasUnderline>Anti-malware policy settings</Link>.
            </>
          )}
        />
      );
    }

    if (!run.complete) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The latest run did not read Microsoft Intune in full"
          description="One or more Microsoft Graph listings stopped early or were rate limited, so affected checks stay insufficient evidence until a full run finishes."
        />
      );
    }
  }

  return null;
}
