# Where to keep the server encryption secret

Every instance serving a database needs the same secret. It protects connector credentials,
AI drafting keys, notification settings, signing keys and sealed authenticator secrets.
The API derives keys per purpose in memory. Changing the secret without re-sealing the
database makes those values unreadable.

**Choose a mounted file** if the service is allowed to read a plaintext secret from a
protected mount. A secret manager can deliver that file without keeping it on the database
disk. **Choose envelope encryption** if only ciphertext should be provisioned to the host.
A separate operator wraps the server secret with a managed key. The API can only decrypt
or unwrap that ciphertext. The managed key remains in the key service. Both methods
expose the server secret to a running API process. Restrict host administration, debugging,
core dumps and swap accordingly. Neither method protects against a compromised API process.

## Hosting choices

| Installation | Storage and access | Backup and change procedure |
| --- | --- | --- |
| Own server, VM or Compose | Use a dedicated directory outside the database volume and its snapshots. Give the service account read access only, for example a private directory and file mode 0400. In the published image the service account is user 10001, so with mode 0400 that user must own the file (`sudo chown 10001:10001`). With Compose, `scripts/setup.sh` makes the file in `secrets/` of the checkout, a folder only you can open. For another place set `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` to the host path and add `-f compose.encryption-secret.yaml` to mount it read-only. | Escrow a separate encrypted copy with a recovery operator. Stage a second file for offline rotation and recreate containers with the new mount. |
| macOS | Use a private file readable only by the account running the API. Alternatively have a launcher retrieve it from Keychain into a restricted temporary mount. The API has no native Keychain reader. | Keep an independent recovery copy outside the Mac and its backups. Rotate offline, update the Keychain item or file, then relaunch. |
| [Cloud installer](../deploy/cloud/README.md) | The installer generates `/var/lib/opencompliance/secrets/encryption-secret`. Restrict host access. A whole-disk snapshot can include both the database and this file. | The installer backup excludes the file. Escrow it separately. Stop the stack for rotation, install the confirmed replacement at that path and recreate the app. Keep the original for old backups. |
| Google Cloud | Mount a pinned Secret Manager version for the workload with access to that secret only, or select Google Cloud KMS below. | Retain the secret version or ciphertext and corresponding enabled key version. Switch the mount or envelope after offline rotation. |
| AWS | Mount a Secrets Manager version with a workload role scoped to that secret, or select AWS KMS. | Preserve the matching secret version or ciphertext and KMS key. Pin the replacement before restarting tasks. |
| Azure | Mount a Key Vault secret with a dedicated identity limited to reading it, or unwrap with a Key Vault key. | Retain the matching secret or ciphertext and exact key version. Update the version reference after rotation. |
| Oracle Cloud | Mount a Vault secret restricted to the workload or use Vault cryptographic operations. | Retain the secret version or ciphertext and the original Vault key versions. Switch the deployment after rotation. |
| Kubernetes on any cloud | Restrict Secret reads and permission to create pods in the namespace. Give only the API and offline rotation job access. See below. | Keep recovery material outside the cluster. Suspend controllers and jobs, scale to zero, rotate once, then update references and restart every replica. |

On a VM, an operator can unlock a passphrase-protected or TPM-bound file into a private
memory-backed mount before startup. Keep a recovery path independent of the TPM. The API
reads the unlocked file. Never put passphrases or secret bytes in environment values, shell
arguments, logs or a repository.

### Kubernetes

The [chart](../deploy/helm/open-compliance/templates/deployment.yaml) mounts the
`encryption-secret` key of `existingSecret` at `/run/secrets/encryption-secret`.
Verify [encryption at rest and RBAC](https://kubernetes.io/docs/concepts/security/secrets-good-practices/)
for Secrets and protect etcd backups. An external secret operator that synchronizes into
a Kubernetes Secret still creates a copy in the cluster. Pin the version and disable
automatic replacement of the server secret.

For a direct mount, bind a dedicated service account to the external identity and use the
provider's integration for [GKE](https://docs.cloud.google.com/secret-manager/docs/secret-manager-managed-csi-component),
[EKS](https://docs.aws.amazon.com/secretsmanager/latest/userguide/integrate_eks.html),
[AKS](https://learn.microsoft.com/en-us/azure/aks/csi-secrets-store-driver) or
[OKE](https://docs.oracle.com/en-us/iaas/Content/ContEng/Tasks/contengmanagingsecrets.htm).
For a custom mount replace the chart's secret item and point the file setting at the
mount. For envelope mode remove both the chart's file setting and encryption-secret
volume item, keeping the other required items. Adding extra environment variables alone
does not remove the built-in file setting. The standard installer also assumes file mode.
Use a custom deployment for envelope mode.

## Configure envelope encryption

Leave `OPEN_COMPLIANCE_ENCRYPTION_SOURCE` unset or set it to `file` for normal file
hosting. No cloud account is required. For a managed key, unset
`OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` and provision the following in the API and
operator command environment. With Compose, pass these settings explicitly to the app
service and mount the referenced files read-only at their container paths.

1. Use a separate provisioning identity to wrap at least 32 random bytes. To move an
   existing file without rotating, encrypt its exact UTF-8 bytes after removing trailing
   CR and LF, exactly as the file reader does. Do not wrap a hex or base64 decoding of
   that text. Do not use additional authenticated data or a custom encryption context.
2. Set `OPEN_COMPLIANCE_ENCRYPTION_SOURCE` and `OPEN_COMPLIANCE_KMS_KEY_ID` from
   the table. Set `OPEN_COMPLIANCE_KMS_CIPHERTEXT_FILE` to a file containing only the
   encoded ciphertext, on one line. Protect its integrity and restrict changes to the
   deployment operator. Keep an independent copy with the key and version identifiers.
3. Grant the runtime only the listed operation on that one key. Use separate credentials
   from collection connectors. Every cold start and operator invocation needs access to
   the service. Supply fresh access tokens before starting the process.

| Source | Key ID, ciphertext and credentials | Runtime permission |
| --- | --- | --- |
| `aws-kms` | Symmetric key ARN, standard base64 ciphertext blob, `AWS_REGION` in the commercial partition and an [SDK workload role](https://docs.aws.amazon.com/sdk-for-rust/latest/dg/credproviders.html). | [kms:Decrypt](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html) |
| `google-kms` | `projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY`, symmetric ciphertext in standard base64. Set `OPEN_COMPLIANCE_KMS_ACCESS_TOKEN_FILE` to a Google OAuth access token file. | [cloudkms.cryptoKeyVersions.useToDecrypt](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/decrypt) |
| `azure-vault` | `VAULT/KEY/VERSION` in public Azure. Use RSA-OAEP-256 wrapped bytes in unpadded base64url. Set `OPEN_COMPLIANCE_KMS_ACCESS_TOKEN_FILE` to an Entra access token file for Key Vault. | [keys/unwrapKey](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/unwrap-key/unwrap-key) |
| `oracle-vault` | Symmetric key OCID and standard base64 ciphertext. Set `OPEN_COMPLIANCE_KMS_VAULT_PREFIX` and `OPEN_COMPLIANCE_KMS_REGION` from `PREFIX-crypto.kms.REGION.oraclecloud.com`, `OPEN_COMPLIANCE_KMS_SIGNER_ID` to `tenancyOCID/userOCID/fingerprint` and `OPEN_COMPLIANCE_KMS_PRIVATE_KEY_FILE` to the dedicated API signer's unencrypted PKCS#8 RSA PEM file. | [KEY_DECRYPT](https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/keypolicyreference.htm) |

Google and Azure expect a raw access token without a Bearer prefix. Use a workload identity
helper to supply it. Oracle needs a separately protected signing credential. When that is
unsuitable, prefer the external secret mount. The API resolves the envelope once per
process and retains the derived secret in memory. A failed unwrap blocks startup.

## Verify, rotate and restore

Run `open-compliance-api check-deployment` with the deployment configuration, then
`open-compliance-api verify-recovery` against the intended database. Require
`encryptionSecret` to be `verified` for existing active sealed data. Configuration
alone cannot establish that the key matches the data. Refuse an unreadable or short
secret, conflicting sources or a failed unwrap. Treat broad file access and placement
in the database volume as deployment warnings to check manually. The checker does not
inspect filesystem permissions or backup boundaries. Settings should expose at most
whether encryption is configured and the source type. Keep paths, identifiers,
ciphertext, credentials and secrets out of the browser.

Changing a wrapping key while preserving the exact server secret requires only a new
envelope. Verify it before switching every instance. To change the **server secret**,
follow [offline rotation and rollback](encryption-rotation.md). Allow downtime. For
envelope mode keep the old provider configuration active during rotation. Stage the new
secret in a private memory-backed file for `OPEN_COMPLIANCE_NEW_ENCRYPTION_SECRET_FILE`
and independently wrap those same bytes without a trailing newline. After commit,
switch to the new envelope, verify and restart. Remove the temporary file after checking
recovery. If policy forbids even a temporary plaintext mount, the rotation command
cannot currently take a wrapped replacement directly.

For each backup record the corresponding secret version or envelope and key version.
Protect the recovery identity independently of the application. Test restoration in
isolation before retiring a version. Deleting the last usable key or secret can make
every matching backup unreadable.
