# Install Open Compliance on Kubernetes

Run the commands from a repository checkout with Helm 3, kubectl and access to a cluster.
The [chart](../deploy/helm/open-compliance/values.yaml) runs one copy of the published image.
It serves the React app and API on port 3000 and applies database migrations at startup.

## Prepare storage and credentials

Use a private PostgreSQL database reachable from the cluster. Give the app's role permission
to create and alter objects in its schema. Save the connection URL on one line in a private
file called `database-url`. Use `sslmode=verify-full` and a hostname matching the certificate
for a remote database.

Choose a storage class that supports ReadWriteOnce, POSIX permissions and Kubernetes
`fsGroup`. The chart requests 10 GiB from the default class. Set `evidence.size` and
`evidence.storageClassName` before installing, or set `evidence.existingClaim` to a dedicated
claim in the same namespace. UID 10001 must be able to create the `evidence` directory at
the volume root. The app refuses evidence accessible to other users. The storage driver
must preserve private directory and file modes across mounts.

Create the Secret outside Helm. Run these commands in a private directory outside the
checkout. Generate the encryption secret **only for a new installation**. Keep a separate
backup of it so you can recover signing keys and encrypted credentials.

```sh
kubectl create namespace compliance
umask 077
openssl rand -base64 32 > encryption-secret
kubectl -n compliance create secret generic open-compliance \
  --from-file=encryption-secret --from-file=database-url
```

If you already manage the Secret, set `existingSecret` to its name. Keep both keys in
the same Secret. Never put credentials in values files or Helm arguments.

## Install with HTTPS

Return to the repository root. Point DNS at your ingress controller and provision a TLS Secret for the host in the
`compliance` namespace. Save the following as `site.yaml`, replacing the example values.
The ingress sends all paths to the app and sets its public origin to `https://` plus the host.
Configure the controller to redirect HTTP to HTTPS and allow the upload sizes you need.

```yaml
ingress:
  enabled: true
  className: nginx
  host: compliance.example.org
  tlsSecretName: compliance-tls
```

If the registry requires authentication, add `imagePullSecrets: [{name: registry}]`
to the top level and supply that pull Secret in the namespace. Adjust CPU and memory
requests and limits under `resources`.

```sh
helm install office deploy/helm/open-compliance -n compliance -f site.yaml --wait --timeout 15m
curl --fail https://compliance.example.org/api/health/ready
```

## Try the bundled database locally

For a fresh trial, skip the external database and ingress steps. Start in a new private
directory outside the checkout.
The single PostgreSQL 16 instance gets its own 8 GiB claim. Use a URL-safe password
because Kubernetes inserts it into the connection URL. The database initializes it only
on the first start with an empty volume.

```sh
kubectl create namespace compliance
umask 077
openssl rand -base64 32 > encryption-secret
openssl rand -hex 24 | tr -d '\n' > postgres-password
kubectl -n compliance create secret generic open-compliance \
  --from-file=encryption-secret --from-file=postgres-password
```

From the repository root, install and forward the service to your workstation.

```sh
helm install office deploy/helm/open-compliance -n compliance \
  --set postgresql.enabled=true --wait --timeout 15m
kubectl -n compliance port-forward service/oc-office 3000:3000
```

Keep the forward running and open <http://127.0.0.1:3000>. On a slow first database
start the app may restart while waiting for PostgreSQL.

## Create the first administrator

In a private terminal, retrieve the one-time link and open it to finish setup.
Restrict access to pod logs because startup also prints a setup link.

```sh
kubectl -n compliance exec deployment/oc-office -c app -- open-compliance-api setup-link
```

The [readiness probe](operations.md) checks PostgreSQL, migrations and evidence storage.
If installation times out, inspect `kubectl -n compliance get pods,pvc` and describe any
pending pod to check Secret names, image access and volume provisioning.

## Upgrade

1. Schedule downtime. The Deployment stops the old pod before starting its replacement.
   Pause writes and take a consistent [backup](workspace-recovery.md) of PostgreSQL and
   the evidence volume. Verify you have the original encryption secret.
2. Check out the desired release containing the chart. Review its defaults and
   [release notes](../CHANGELOG.md). The image follows the chart's `appVersion` unless
   you pin `image.tag` in your values. Preserve the same release name, namespace,
   database and evidence claim. For the trial replace `-f site.yaml` with
   `--set postgresql.enabled=true` in both commands.
3. Render, apply and check the new version.

```sh
helm template office deploy/helm/open-compliance -n compliance -f site.yaml
helm upgrade office deploy/helm/open-compliance -n compliance -f site.yaml --wait --timeout 15m
kubectl -n compliance exec deployment/oc-office -c app -- open-compliance-api check-deployment
```

Restart the Deployment after changing database credentials in place. Changing the
encryption secret would make existing encrypted data unreadable. Migrations only go
forward. If the new version migrated the database, restore the pre-upgrade backup into
an isolated installation with the previous image before switching traffic back.
Helm rollback alone cannot undo database changes.

Uninstalling the release retains the evidence claim and any trial database claim.
To reuse the evidence claim on reinstall, set `evidence.existingClaim: oc-office-files`.
Deleting the namespace can delete both claims.
