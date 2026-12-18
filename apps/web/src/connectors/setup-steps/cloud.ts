import { connectorSetupGuide } from "../../connector-coverage/display";
import { i18n } from "../../i18n";
import type { SetupSteps } from "./types";

const text = i18n.getFixedT(null, "connector-setup-cloud");

/** What the setup script does for one project, written out so the page shows exactly what runs (docs/connector-setup.md). */
const GCP_COMMANDS = [
  "P=PROJECT_ID",
  "SA=open-compliance-reader@$P.iam.gserviceaccount.com",
  "gcloud services enable iamcredentials.googleapis.com iam.googleapis.com cloudresourcemanager.googleapis.com serviceusage.googleapis.com storage.googleapis.com sqladmin.googleapis.com logging.googleapis.com run.googleapis.com cloudfunctions.googleapis.com cloudkms.googleapis.com bigquery.googleapis.com essentialcontacts.googleapis.com monitoring.googleapis.com --project $P",
  "gcloud iam service-accounts describe $SA --project $P >/dev/null 2>&1 || gcloud iam service-accounts create open-compliance-reader --project $P --display-name \"Open Compliance read-only\"",
  "gcloud iam roles describe openComplianceReadOnly --project $P >/dev/null 2>&1 || gcloud iam roles create openComplianceReadOnly --project $P --title \"Open Compliance Read-Only Metadata\" --stage GA --permissions backupdr.backupVaults.list,backupdr.backupPlans.list,backupdr.backupPlanAssociations.list,backupdr.locations.list,backupdr.operations.list,cloudsecurityscanner.scans.list,cloudsecurityscanner.scanruns.list,compute.instances.list,logging.sinks.list",
  "for r in roles/iam.securityReviewer roles/osconfig.viewer roles/securitycenter.findingsViewer roles/serviceusage.serviceUsageViewer roles/cloudfunctions.viewer roles/appengine.appViewer roles/container.clusterViewer roles/bigquery.metadataViewer projects/$P/roles/openComplianceReadOnly; do gcloud projects add-iam-policy-binding $P --member serviceAccount:$SA --role $r --condition None --quiet >/dev/null; done",
  "gcloud iam service-accounts keys create key.json --iam-account $SA",
  "cloudshell download key.json",
].join("\n");

/** Cloud and hosting providers. */
export const cloudSetupSteps: SetupSteps = {
  google_cloud: () => [
    {
      text: text("googleCloud.openCloudShell"),
      link: { href: "https://shell.cloud.google.com/?show=terminal", label: text("googleCloud.openCloudShellLink") },
    },
    {
      text: text("googleCloud.runScript"),
      code: GCP_COMMANDS,
    },
    {
      text: text("googleCloud.organization"),
      link: { href: connectorSetupGuide("set-up-with-the-script").site, label: i18n.t("evidence-connectors:setupSteps.openSetupGuide") },
    },
    { text: text("googleCloud.connect") },
  ],
};
