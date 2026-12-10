import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { Fragment, type ReactNode } from "react";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  DEFENDER_API_PERMISSIONS,
  DEFENDER_SCOPE,
  GRAPH_API_PERMISSIONS,
  GRAPH_SCOPE,
  isMissingOrIncompleteRoster,
  isNoMachinesInRetention,
  MACHINE_READ_ALL_PERMISSION,
  parameterLabel,
  SECURITY_ALERT_READ_ALL_PERMISSION,
  SECURITY_INCIDENT_READ_ALL_PERMISSION,
  SENSOR_COVERAGE_RULE_ID,
  VULNERABILITY_READ_ALL_PERMISSION,
  type DataFailure,
} from "./defenderMeta";
import type {
  MicrosoftDefenderEndpointConnection,
  MicrosoftDefenderEndpointCredentialSource,
  MicrosoftDefenderEndpointRunFailure,
} from "./transport";

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

function formatCodeList(items: readonly string[]): ReactNode {
  return items.map((item, index) => (
    <Fragment key={item}>
      {index > 0 && (index === items.length - 1 ? (items.length > 2 ? ", and " : " and ") : ", ")}
      <Code size="inherit"><BreakAtSeparators value={item} /></Code>
    </Fragment>
  ));
}

function credentialFileReference(
  credentialSource: MicrosoftDefenderEndpointCredentialSource | null,
): ReactNode {
  if (credentialSource === "client_secret") {
    return (
      <>
        <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE" /> names a readable
        file holding the app secret
      </>
    );
  }
  if (credentialSource === "client_certificate") {
    return (
      <>
        <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> names a
        readable PEM file containing the X.509 certificate and RSA private key
      </>
    );
  }
  return (
    <>
      <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE" /> or{" "}
      <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> names a
      readable credential file on the server
    </>
  );
}

function failureNotice(
  failure: MicrosoftDefenderEndpointRunFailure,
  credentialSource: MicrosoftDefenderEndpointCredentialSource | null,
): { title: string; description: ReactNode } {
  switch (failure) {
    case "credential_unreadable":
      return {
        title: "The Microsoft Defender for Endpoint credential file could not be read",
        description: (
          <>
            Nothing was read from Microsoft Defender for Endpoint. Check that{" "}
            {credentialFileReference(credentialSource)}, then run again.
          </>
        ),
      };
    case "not_rsa_key":
      return {
        title: "The certificate's private key is not an RSA key",
        description: (
          <>
            Nothing was read from Microsoft Defender for Endpoint. Microsoft Entra certificate assertions require an
            RSA private key (PS256): replace the PEM file at{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> with an RSA
            certificate and key, then run again.
          </>
        ),
      };
    case "consent_missing":
      return {
        title: "Admin consent is missing for WindowsDefenderATP permissions",
        description: (
          <>
            Microsoft Entra ID refused token issuance for{" "}
            <Code size="inherit"><BreakAtSeparators value={DEFENDER_SCOPE} /></Code> because tenant admin consent has
            not been granted for WindowsDefenderATP application permissions{" "}
            {formatCodeList([MACHINE_READ_ALL_PERMISSION, VULNERABILITY_READ_ALL_PERMISSION])}. Grant admin consent on
            the app registration and run again.
          </>
        ),
      };
    case "token_refused":
      return {
        title: "Microsoft Entra ID refused the Defender app credential",
        description:
          "Nothing was read from Microsoft Defender for Endpoint. The client secret or certificate may have expired or been revoked: rotate the credential file on the server and run again.",
      };
    case "rate_limited":
      return {
        title: "Microsoft Entra ID throttled token requests",
        description:
          "Token acquisition exceeded the retry budget after requests were throttled. Wait briefly and run again.",
      };
    case "token_unavailable":
      return {
        title: "Microsoft Entra ID could not be reached",
        description:
          "Nothing was read from Microsoft Defender for Endpoint because the token endpoint did not answer. Run again once connectivity recovers.",
      };
  }
}

function graphFailureNotice(
  failure: MicrosoftDefenderEndpointRunFailure,
  credentialSource: MicrosoftDefenderEndpointCredentialSource | null,
): { status: "error" | "warning"; title: string; description: ReactNode } {
  const scope = <Code size="inherit"><BreakAtSeparators value={GRAPH_SCOPE} /></Code>;
  switch (failure) {
    case "credential_unreadable":
      return {
        status: "error",
        title: "Microsoft Graph token acquisition could not read the credential file",
        description: (
          <>
            Microsoft Graph Security checks could not obtain a token for {scope}. Check that{" "}
            {credentialFileReference(credentialSource)}, then run again.
          </>
        ),
      };
    case "not_rsa_key":
      return {
        status: "error",
        title: "Microsoft Graph certificate assertions require an RSA private key",
        description: (
          <>
            Microsoft Graph Security checks could not obtain a token for {scope} because the PEM file at{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> does not hold an
            RSA private key (PS256). Replace the PEM file and run again.
          </>
        ),
      };
    case "token_refused":
      return {
        status: "error",
        title: "Microsoft Entra ID refused the app credential for Microsoft Graph",
        description: (
          <>
            Microsoft Graph Security checks could not obtain a token for {scope}. The client secret or certificate may
            have expired or been revoked: rotate the credential file on the server and run again.
          </>
        ),
      };
    case "consent_missing":
      return {
        status: "warning",
        title: "Admin consent is missing for Microsoft Graph Security permissions",
        description: (
          <>
            Microsoft Entra ID refused token issuance for {scope}. Grant tenant admin consent on the app registration
            for Microsoft Graph application permissions{" "}
            {formatCodeList([SECURITY_ALERT_READ_ALL_PERMISSION, SECURITY_INCIDENT_READ_ALL_PERMISSION])}, then run
            again.
          </>
        ),
      };
    case "rate_limited":
      return {
        status: "warning",
        title: "Microsoft Entra ID throttled Microsoft Graph token requests",
        description: (
          <>
            Token acquisition for {scope} exceeded the retry budget after requests were throttled. Wait briefly and run
            again.
          </>
        ),
      };
    case "token_unavailable":
      return {
        status: "warning",
        title: "Microsoft Entra ID could not issue a Microsoft Graph token",
        description: (
          <>
            Microsoft Graph Security checks could not reach the token endpoint for {scope}. Run again once connectivity
            recovers.
          </>
        ),
      };
  }
}

function missingPermissionsNotice(
  missingPermissions: readonly string[],
): { title: string; description: ReactNode } {
  const missingDefender = missingPermissions.filter((permission) => DEFENDER_API_PERMISSIONS.has(permission));
  const missingGraph = missingPermissions.filter((permission) => GRAPH_API_PERMISSIONS.has(permission));
  const missingOther = missingPermissions.filter(
    (permission) => !DEFENDER_API_PERMISSIONS.has(permission) && !GRAPH_API_PERMISSIONS.has(permission),
  );
  const defenderScope = <Code size="inherit"><BreakAtSeparators value={DEFENDER_SCOPE} /></Code>;
  const graphScope = <Code size="inherit"><BreakAtSeparators value={GRAPH_SCOPE} /></Code>;

  if (missingDefender.length > 0 && missingGraph.length === 0 && missingOther.length === 0) {
    return {
      title: `Microsoft Defender for Endpoint refused ${listFormat.format(missingDefender)}`,
      description: (
        <>
          Grant the Entra app registration WindowsDefenderATP application{" "}
          {missingDefender.length === 1 ? "permission" : "permissions"} {formatCodeList(missingDefender)} with tenant
          admin consent for scope {defenderScope}.
        </>
      ),
    };
  }

  if (missingGraph.length > 0 && missingDefender.length === 0 && missingOther.length === 0) {
    return {
      title: `Microsoft Graph refused ${listFormat.format(missingGraph)}`,
      description: (
        <>
          Grant the Entra app registration Microsoft Graph application{" "}
          {missingGraph.length === 1 ? "permission" : "permissions"} {formatCodeList(missingGraph)} with tenant admin
          consent for scope {graphScope}.
        </>
      ),
    };
  }

  if (missingDefender.length > 0 && missingGraph.length > 0 && missingOther.length === 0) {
    return {
      title: `Required permissions were refused: ${listFormat.format(missingPermissions)}`,
      description: (
        <>
          Grant tenant admin consent on the Entra app registration for WindowsDefenderATP{" "}
          {formatCodeList(missingDefender)} (scope {defenderScope}) and Microsoft Graph{" "}
          {formatCodeList(missingGraph)} (scope {graphScope}).
        </>
      ),
    };
  }

  return {
    title: `Required permissions were refused: ${listFormat.format(missingPermissions)}`,
    description: (
      <>
        Grant tenant admin consent on the Entra app registration for {formatCodeList(missingPermissions)}, then run
        again.
      </>
    ),
  };
}

/**
 * The single prioritized notice shown above the connection facts strip:
 * refresh/catalog failures, disconnected state, token acquisition failure, missing permissions,
 * missing operator parameters, Defender API / retention / pagination errors, or missing/incomplete device roster.
 */
export default function MicrosoftDefenderEndpointNotice({ connection, dataFailure }: {
  connection: MicrosoftDefenderEndpointConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Microsoft Defender for Endpoint data could not be refreshed and the tests catalog could not be loaded"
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
          title="Microsoft Defender for Endpoint data and the tests catalog could not be refreshed"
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
          title="Microsoft Defender for Endpoint data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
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
          description="Catalog metadata for Microsoft Defender for Endpoint tests could not be loaded. Try again."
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
        title="Microsoft Defender for Endpoint is disconnected"
        description={(
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect Microsoft Defender for Endpoint on{" "}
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

  if (run?.graphFailure) {
    const notice = graphFailureNotice(run.graphFailure, connection.credentialSource);
    return (
      <Banner
        status={notice.status}
        role={notice.status === "error" ? "alert" : "status"}
        title={notice.title}
        description={notice.description}
      />
    );
  }

  const missingPermissions = connection.permissions
    .filter((item) => !item.optional && item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    const notice = missingPermissionsNotice(missingPermissions);
    return (
      <Banner
        status="warning"
        role="status"
        title={notice.title}
        description={notice.description}
      />
    );
  }

  if (run) {
    const { assessment } = run;

    if (assessment.missingParameters.length > 0) {
      const names = assessment.missingParameters.map(parameterLabel);
      return (
        <Banner
          status="warning"
          role="status"
          title={`${listFormat.format(names)} not set`}
          description={(
            <>
              Failing computers can be exempted only after an operator confirms excluded devices or selects none in{" "}
              <Link href={testHref(SENSOR_COVERAGE_RULE_ID)} hasUnderline>Sensor coverage settings</Link>.
            </>
          )}
        />
      );
    }

    if (!hasCompleteCollection(assessment)) {
      if (connection.health === "revoked") {
        const machinesUnauthorized = run.machinesError === "unauthorized"
          || run.machinesError === "authentication";
        return machinesUnauthorized ? (
          <Banner
            status="error"
            role="alert"
            title="Microsoft Defender for Endpoint rejected the bearer token"
            description="The machines endpoint rejected the credentials as unauthorized. Check the Entra app registration credentials on the server and run again."
          />
        ) : (
          <Banner
            status="error"
            role="alert"
            title="A Defender or Microsoft Graph endpoint rejected the bearer token"
            description="One or more Defender or Microsoft Graph checks received an unauthorized response. Check the Entra app registration credentials on the server and run again."
          />
        );
      }
      if (assessment.coverageReasons.includes("rate_limit")) {
        return (
          <Banner
            status="warning"
            role="status"
            title="Microsoft Defender for Endpoint throttled requests"
            description="The machines listing was throttled beyond the retry budget. Wait briefly and run again."
          />
        );
      }
      if (assessment.coverageReasons.includes("pagination_gap")) {
        return (
          <Banner
            status="warning"
            role="status"
            title="The latest run stopped before reading every Defender machine"
            description="Pagination stopped mid-listing or returned an invalid continuation link. Run again to complete collection."
          />
        );
      }
      if (isNoMachinesInRetention(connection)) {
        return (
          <Banner
            status="warning"
            role="status"
            title="No machines reported within Defender's retention window"
            description="Check that devices are onboarded and reporting to Defender, then run again."
          />
        );
      }
      if (isMissingOrIncompleteRoster(connection)) {
        if (!assessment.rosterSource) {
          return (
            <Banner
              status="warning"
              role="status"
              title="No device roster is recorded for this workspace"
              description={(
                <>
                  Run a device connector such as Microsoft Intune, Jamf Pro, or Rippling from{" "}
                  <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to record a complete
                  roster, then run again.
                </>
              )}
            />
          );
        }
        return (
          <Banner
            status="warning"
            role="status"
            title={`The latest device roster from ${assessment.rosterSource} is incomplete`}
            description="Run the device connector until it records a complete roster, then run Microsoft Defender for Endpoint again."
          />
        );
      }
      return (
        <Banner
          status="warning"
          role="status"
          title="The latest run did not read Microsoft Defender for Endpoint in full"
          description="The machines endpoint was unavailable or returned an unreadable response. Run again once connectivity recovers."
        />
      );
    }

    if (connection.health === "revoked") {
      return (
        <Banner
          status="error"
          role="alert"
          title="A Defender or Microsoft Graph endpoint rejected the bearer token"
          description="One or more Defender or Microsoft Graph checks received an unauthorized response. Check the Entra app registration credentials on the server and run again."
        />
      );
    }

    if (connection.health === "degraded") {
      return (
        <Banner
          status="warning"
          role="status"
          title="One or more companion Defender checks could not complete"
          description="Sensor coverage finished, while a companion Defender or Microsoft Graph endpoint was unavailable, throttled, unlicensed, or interrupted. Open the affected test to inspect the cause."
        />
      );
    }

    if (assessment.inScope === 0 && assessment.outcome === "insufficient_evidence") {
      return (
        <Banner
          status="warning"
          role="status"
          title="No managed computers were in scope"
          description="The latest device roster contained no in-scope desktop computers after excluding mobile devices and exempt entries."
        />
      );
    }
  }

  return null;
}
