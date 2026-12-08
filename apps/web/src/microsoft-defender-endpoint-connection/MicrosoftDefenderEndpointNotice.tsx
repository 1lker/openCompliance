import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  isMissingOrIncompleteRoster,
  isNoMachinesInRetention,
  MACHINE_READ_ALL_PERMISSION,
  parameterLabel,
  SENSOR_COVERAGE_RULE_ID,
  type DataFailure,
} from "./defenderMeta";
import type {
  MicrosoftDefenderEndpointConnection,
  MicrosoftDefenderEndpointCredentialSource,
  MicrosoftDefenderEndpointRunFailure,
} from "./transport";

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

function failureNotice(
  failure: MicrosoftDefenderEndpointRunFailure,
  credentialSource: MicrosoftDefenderEndpointCredentialSource | null,
): { title: string; description: ReactNode } {
  switch (failure) {
    case "credential_unreadable":
      return {
        title: "The Microsoft Defender for Endpoint credential file could not be read",
        description: credentialSource === "client_secret" ? (
          <>
            Nothing was read from Microsoft Defender for Endpoint. Check that{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE" /> names a readable
            file holding the app secret, then run again.
          </>
        ) : credentialSource === "client_certificate" ? (
          <>
            Nothing was read from Microsoft Defender for Endpoint. Check that{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> names a
            readable PEM file containing the X.509 certificate and RSA private key, then run again.
          </>
        ) : (
          <>
            Nothing was read from Microsoft Defender for Endpoint. Check that{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE" /> or{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> names a
            readable credential file on the server, then run again.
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
        title: `Admin consent is missing for ${MACHINE_READ_ALL_PERMISSION}`,
        description:
          "Microsoft Entra ID refused token issuance because tenant admin consent has not been granted for the WindowsDefenderATP application permission Machine.Read.All. Grant admin consent on the app registration and run again.",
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
          "Token acquisition exceeded the retry budget (HTTP 429). Wait briefly and run again; connection health shows when requests succeed.",
      };
    case "token_unavailable":
      return {
        title: "Microsoft Entra ID could not be reached",
        description:
          "Nothing was read from Microsoft Defender for Endpoint because the token endpoint did not answer. Run again once connectivity recovers.",
      };
  }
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

  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`Microsoft Defender for Endpoint refused ${listFormat.format(missingPermissions)}`}
        description={(
          <>
            Grant the Entra app registration WindowsDefenderATP application permission{" "}
            <Code size="inherit"><BreakAtSeparators value={MACHINE_READ_ALL_PERMISSION} /></Code> with tenant admin
            consent, and confirm token scope{" "}
            <Code size="inherit">
              <BreakAtSeparators value="https://api.securitycenter.microsoft.com/.default" />
            </Code>. Sensor coverage stays insufficient evidence until access is granted.
          </>
        )}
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
      if (assessment.coverageReasons.includes("rate_limit")) {
        return (
          <Banner
            status="warning"
            role="status"
            title="Microsoft Defender for Endpoint throttled requests"
            description="The machines listing hit HTTP 429 beyond the retry budget, so sensor coverage stays insufficient evidence until a complete run finishes."
          />
        );
      }
      if (assessment.coverageReasons.includes("pagination_gap")) {
        return (
          <Banner
            status="warning"
            role="status"
            title="The latest run stopped before reading every Defender machine"
            description="Pagination stopped mid-listing or returned an invalid continuation link, so sensor coverage stays insufficient evidence until a complete run finishes."
          />
        );
      }
      if (connection.health === "revoked") {
        return (
          <Banner
            status="error"
            role="alert"
            title="Microsoft Defender for Endpoint rejected the bearer token"
            description="The machines endpoint returned HTTP 401 Unauthorized. Check the Entra app registration credentials on the server and run again."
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
                  Microsoft Defender for Endpoint joins machines against the workspace&apos;s shared device roster.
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
            description="Sensor coverage stays insufficient evidence until a device connector records a complete device roster for this workspace."
          />
        );
      }
      if (isNoMachinesInRetention(connection)) {
        return (
          <Banner
            status="warning"
            role="status"
            title="No machines reported within Defender's retention window"
            description="Microsoft Defender for Endpoint returned HTTP 404 on the first page of GET /api/machines, meaning no machines have reported within the tenant retention period. This is recorded as insufficient evidence, never a pass."
          />
        );
      }
      return (
        <Banner
          status="warning"
          role="status"
          title="The latest run did not read Microsoft Defender for Endpoint in full"
          description="The machines endpoint was unavailable or returned an unreadable response, so sensor coverage stays insufficient evidence until a complete run finishes."
        />
      );
    }

    if (assessment.inScope === 0 && assessment.outcome === "insufficient_evidence") {
      return (
        <Banner
          status="warning"
          role="status"
          title="No managed computers were in scope"
          description="The latest device roster contained no in-scope desktop computers after excluding mobile devices and exempt entries, so sensor coverage stays insufficient evidence."
        />
      );
    }
  }

  return null;
}
