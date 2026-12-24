# Install Open Compliance on Kubernetes

Use Helm 3 and kubectl with access to a cluster. Download the `open-compliance-<version>.tgz`
asset from the desired [release](https://github.com/1lker/openCompliance/releases).
Set `CHART` to its absolute path. Each package uses the matching image tag.
If installing from a checkout instead, set `CHART` to the absolute path of
`deploy/helm/open-compliance` and pass `--set-string image.tag=<published-version>`
(without the leading `v`) to every Helm command.
The [chart](../deploy/helm/open-compliance/values.yaml) runs one copy of the published image.
It serves the React app and API on port 3000 and applies database migrations at startup.

## Prepare storage and credentials

Review [server encryption on Kubernetes](server-encryption.md#kubernetes) before creating
the Secret. The packaged chart expects a file. A direct external mount or managed key
service needs deployment changes.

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

For shared HTTPS sign-in, register a [confidential OIDC client](sign-in-and-access.md#shared-sign-in-with-oidc)
with callback `https://compliance.example.org/api/oidc/callback` (substitute your host).
Save its secret in `oidc-client-secret`. Confirm the issuer, client ID and exact ACR your
provider emits after MFA.

Create the Secret outside Helm. Run these commands in a private directory outside the
checkout. Generate the encryption secret **only for a new installation**. Keep a separate
backup of it so you can recover signing keys and encrypted credentials.

```sh
kubectl create namespace compliance
umask 077
openssl rand -base64 32 > encryption-secret
kubectl -n compliance create secret generic open-compliance \
  --from-file=encryption-secret --from-file=database-url --from-file=oidc-client-secret
```

If you already manage the Secret, set `existingSecret` to its name. Use `auth.oidc.clientSecretKey`
to select a different key in that Secret. Never put credentials in values files or Helm arguments.

## Install with HTTPS

Point DNS at your ingress controller and provision a TLS Secret for the host in the
`compliance` namespace. Save the following as `site.yaml`, replacing the example values.
The ingress sends all paths to the app and sets its public origin to `https://` plus the host.
If TLS terminates upstream, omit `tlsSecretName` and provision the certificate there.
Keep the public origin on HTTPS and redirect HTTP at the edge. Allow the upload sizes
you need. If you use AI drafting, let the ingress wait at least 210 seconds for a response:
a draft can take up to 180 seconds and nothing is sent before it is complete. With
ingress-nginx, set the annotation `nginx.ingress.kubernetes.io/proxy-read-timeout: "210"`
under `ingress.annotations`. Replace the proxy IP below with the actual trusted ingress
peer address.

```yaml
ingress:
  enabled: true
  className: nginx
  host: compliance.example.org
  tlsSecretName: compliance-tls
auth:
  mode: oidc
  oidc:
    issuer: https://id.example.org/realms/company
    clientId: office
    requiredAcr: "mfa"
extraEnv:
  - name: OPEN_COMPLIANCE_TRUSTED_PROXY_IPS
    value: "10.0.0.15"
```

HTTPS requires an explicit `auth.mode`, including when setting `origin` without ingress.
For a private access-code preview, use `auth.mode: preview` and omit the OIDC settings
and client secret. Loopback HTTP defaults to preview.

For [per-source throttling](operations.md), trust only the IPs or dedicated CIDRs of
proxies that sanitize `X-Forwarded-For`, separated by commas. Otherwise all clients may
share a throttle or be able to spoof their source.

If the registry requires authentication, add `imagePullSecrets: [{name: registry}]`
to the top level and supply that pull Secret in the namespace. Adjust CPU and memory
requests and limits under `resources`.

```sh
helm install office "$CHART" -n compliance -f site.yaml --wait --timeout 15m
curl --fail https://compliance.example.org/api/health/ready
```

## Additional app settings

Use Kubernetes environment entries in `extraEnv` and references in `extraEnvFrom`.
Merge these entries with any existing lists in `site.yaml`. Avoid duplicating chart-managed
variables. Project additional keys from `existingSecret` with `extraSecretItems`.
For example, with a ConfigMap named `office-settings` and a `metrics-token` Secret key:

```yaml
extraEnvFrom:
  - configMapRef:
      name: office-settings
extraSecretItems:
  - key: metrics-token
    path: metrics-token
extraEnv:
  - name: OPEN_COMPLIANCE_METRICS_TOKEN_FILE
    value: /run/secrets/metrics-token
```

The server refuses to start with a metrics token and no metrics listener. In this example
the ConfigMap must also set `OPEN_COMPLIANCE_METRICS_PUBLIC=true` or
`OPEN_COMPLIANCE_METRICS_BIND`. See [metrics](operations.md#opt-in-prometheus-metrics).

The server contacts vendors' domains and a public breach catalogue every day on its own. On a
cluster without internet access, or to read less often, set `OPEN_COMPLIANCE_VENDOR_SIGNAL_READS`
to `off` or `weekly` before you install or upgrade:

```yaml
extraEnv:
  - name: OPEN_COMPLIANCE_VENDOR_SIGNAL_READS
    value: "off"
```

Keep the quotes: without them YAML reads `off` as false. [Vendors' public signals](self-hosting.md#vendors-public-signals)
lists what is contacted and what is sent.

Each pod opens up to 5 database connections for each processor core it may use, and never more than 20. A CPU limit
on the pod counts, and a node with less than 4 GB of memory lowers the number too. To change that, set
`OPEN_COMPLIANCE_DATABASE_MAX_CONNECTIONS` in `extraEnv` ([Database connections](self-hosting.md#database-connections)).

## Try the bundled database locally

For a fresh trial, skip the external database and ingress steps. Start in a new private
directory outside the checkout.
The single PostgreSQL 16 instance gets its own 8 GiB claim. Use a URL-safe password
because an init container writes the connection URL to a memory-backed file.
The NetworkPolicy permits TCP 5432 from this release’s app pods in the same namespace.
Use a network plugin that enforces policies and check for other policies granting access.
The database initializes the password only
on the first start with an empty volume.

```sh
kubectl create namespace compliance
umask 077
openssl rand -base64 32 > encryption-secret
openssl rand -hex 24 | tr -d '\n' > postgres-password
kubectl -n compliance create secret generic open-compliance \
  --from-file=encryption-secret --from-file=postgres-password
```

Install and forward the service to your workstation.

```sh
helm install office "$CHART" -n compliance \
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
2. Download the new package, update `CHART`, and review its defaults and
   [release notes](../CHANGELOG.md). The image follows the chart's `appVersion` unless
   you pin `image.tag` in your values. Preserve the same release name, namespace,
   database and evidence claim. For the trial replace `-f site.yaml` with
   `--set postgresql.enabled=true` in both commands.
3. Render, apply and check the new version.

```sh
helm template office "$CHART" -n compliance -f site.yaml
helm upgrade office "$CHART" -n compliance -f site.yaml --wait --timeout 35m
kubectl -n compliance exec deployment/oc-office -c app -- open-compliance-api check-deployment
```

The app answers once it has copied the database and applied the new migrations. That takes minutes on a
large database, and Kubernetes gives it up to 30 before it restarts the container. If the upgrade fails or
takes long, read `kubectl -n compliance logs deployment/oc-office -c app`.
[Update by hand](updates.md#docker-compose-by-hand) says what the messages mean.

To get each new release as a pull request in your deployment repository, see [Kubernetes with Helm and Renovate](updates.md#kubernetes-with-helm-and-renovate).

Restart the Deployment after changing database credentials in place. Changing the
encryption secret would make existing encrypted data unreadable. Migrations only go
forward, and Helm rollback alone cannot undo database changes. Before an update
migrates, the app copies its database on the same PostgreSQL server as
`<database>_before_<migration>`; [Undo an update](workspace-recovery.md#undo-an-update)
swaps it back. With more than one replica, set
`OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS=off`, because the copy needs the database to
itself, and take a backup before upgrading instead. The pre-upgrade backup stays the
way back when there is no copy: restore it into an isolated installation with the
previous image before switching traffic back.

Uninstalling the release retains the evidence claim and any trial database claim.
To reuse the evidence claim on reinstall, set `evidence.existingClaim: oc-office-files`.
Deleting the namespace can delete both claims.
