# Kubernetes setup

Connect one cluster to a private workspace. The connector sends only HTTPS GET requests. It reads cluster-wide lists, so use it only where the workspace is permitted to see all namespaces. Pod lists can include environment values. The collector discards raw objects and keeps only names and policy facts. It never requests Secrets or pod logs.

## Connect Kubernetes step by step

1. Have a cluster administrator create a dedicated [ServiceAccount](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) in an existing namespace. The examples use `evidence` and `oc-reader`. Run these commands against the intended cluster with a trusted kubectl context.

   ```sh
   kubectl -n evidence create serviceaccount oc-reader
   kubectl create clusterrole oc-reader --verb=list --resource=namespaces,pods,networkpolicies.networking.k8s.io,clusterrolebindings.rbac.authorization.k8s.io
   kubectl create clusterrolebinding oc-reader --clusterrole=oc-reader --serviceaccount=evidence:oc-reader
   ```

2. This [ClusterRole](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) lets the account list namespaces, pods, NetworkPolicies and ClusterRoleBindings, which is all the connector reads. The built-in `view` role is broader: it also reads ConfigMaps and pod logs. Without `list` on `clusterrolebindings` the bindings check has insufficient evidence. Do not grant cluster-admin.
3. In a trusted [kubeconfig](https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/), find the selected cluster’s `server` and the PEM CA file referenced by `certificate-authority`. If embedded, decode `certificate-authority-data` from base64. Use an HTTPS DNS name with an optional port and no path. Private networks are supported for self-hosted clusters. Localhost, IP literals, link-local destinations and redirects are rejected.
4. Issue a [token](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/) for 30 days with `kubectl -n evidence create token oc-reader --duration=720h`. Without `--duration` the cluster chooses the lifetime, usually one hour, and the next daily read fails. The cluster may also allow less than you ask for: add `-o json` to get the token with the time it ends, in `status.token` and `status.expirationTimestamp`. Keep the token private and replace it before it expires. In **Connectors** open **Kubernetes**, choose **Connect Kubernetes**, enter the server, CA and token and save. The server reads right after the save and then every 24 hours. Review each permission after the first run.

### Narrow a cluster you connected before

The guides of 0.3.1 and earlier gave the account the `view` role. Run the last two commands of step 1, then remove the old grants. The token and the connection stay as they are:

```sh
kubectl delete clusterrolebinding oc-reader-view oc-reader-bindings
kubectl delete clusterrole oc-reader-bindings
```

Run the checks once afterwards. A permission that is missing reads insufficient evidence.

## Kubernetes settings

For server-managed configuration set `OPEN_COMPLIANCE_KUBERNETES_WORKSPACE` to the owning workspace ID and `OPEN_COMPLIANCE_KUBERNETES_URL` to the API origin. Set `OPEN_COMPLIANCE_KUBERNETES_CA_FILE` and `OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE` to paths outside the checkout. Add `-f deploy/compose/kubernetes.yaml` to the existing Compose invocation to mount both files read-only. Each run reads them again, so where the cluster allows only short tokens, a job of your own can renew the token file before each read.

| Check | Evidence and limits |
| --- | --- |
| `kubernetes.cluster-admin-bindings@1` | Names [ClusterRoleBindings](https://kubernetes.io/docs/reference/kubernetes-api/rbac/cluster-role-binding-v1/) referencing cluster-admin, including bootstrap bindings. Review them before changing any grant. |
| `kubernetes.network-policies@1` | Compares [namespaces](https://kubernetes.io/docs/reference/kubernetes-api/core/namespace-v1/) with the complete [NetworkPolicy](https://kubernetes.io/docs/reference/kubernetes-api/networking/network-policy-v1/) list. Presence alone cannot establish traffic isolation. |
| `kubernetes.privileged-pods@1` | Names [pods](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/) with privileged regular, init or ephemeral containers. |
| `kubernetes.pod-security@1` | Checks the explicit [enforce label](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/) for baseline or restricted. Cluster defaults and exemptions are outside the check. |
| `kubernetes.secrets-encryption@1` | Always insufficient evidence. The resource API cannot verify [encryption at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/). Ask the control plane administrator to verify storage separately. |
