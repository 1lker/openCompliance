# OCI setup

Oracle Cloud Infrastructure (OCI) uses signed GET requests. This connector reads active IAM users returned by ListUsers, their active API key ages, native Audit retention, Cloud Guard status and public access on buckets in the selected commercial region, including the root and nested active compartments. It reads no objects or audit events. Other regions and identities outside the IAM listing are outside its scope.

1. Ask an IAM administrator to create a dedicated user in the Default domain. Add it only to a new group named OCReaders. Give the group only the following policy at the tenancy root.

```text
Allow group Default/OCReaders to read users in tenancy
Allow group Default/OCReaders to inspect compartments in tenancy
Allow group Default/OCReaders to read buckets in tenancy
Allow group Default/OCReaders to read cloud-guard-config in tenancy
Allow group Default/OCReaders to read all-resources in tenancy where request.operation = 'GetConfiguration'
```

The final statement limits the broader read verb to the GetConfiguration operation. It also allows operations with that name in other services. Oracle’s [Audit policy reference](https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/auditpolicyreference.htm) lists only ListEvents for audit-events. If configuration access is denied, retention remains undecided. Do not grant write access.

2. Under the dedicated user’s **API keys**, choose **Add API key** and **Generate API key pair**. Download the private key securely, then choose **Add**. Keep the [configuration preview](https://docs.oracle.com/en-us/iaas/Content/API/Concepts/apisigningkey.htm) open.
3. In **Connectors** open **Oracle Cloud Infrastructure** and choose **Connect**. Enter the tenancy OCID, user OCID, region and fingerprint from the preview. Select the unencrypted RSA private PEM file. Save and keep the file private.
4. In **Tests**, set maximum key age and minimum native Audit retention in days. Neither has a default. Oracle [fixes native retention at 365 days](https://docs.oracle.com/en-us/iaas/Content/Audit/Tasks/settingretentionperiod.htm). Run the checks and review any missing permissions separately from failed resources.

For server configuration, use `deploy/compose/oci.yaml`. Set `OPEN_COMPLIANCE_OCI_WORKSPACE` to the private workspace ID and `OPEN_COMPLIANCE_OCI_TENANCY`, `OPEN_COMPLIANCE_OCI_USER`, `OPEN_COMPLIANCE_OCI_REGION` and `OPEN_COMPLIANCE_OCI_FINGERPRINT` from the preview. Set `OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE` to the path of the protected regular PEM file (at most 64 KiB). The server reads it again for each run.

**OCI IAM user MFA** covers every active user, also one that only uses API keys. A console password that is off doesn't show that a user can't sign in: it is [also off for federated users](https://docs.oracle.com/en-us/iaas/Content/Identity/Tasks/managingusersfederated.htm), who sign in through an identity provider. A reviewer can record an API-only user as an exception on the check.
