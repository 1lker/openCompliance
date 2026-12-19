# Kubernetes setup

Connect one cluster to a private workspace using shared OIDC. The connector sends only HTTPS GET requests. It reads cluster-wide lists, so use it only where the workspace is permitted to see all namespaces. Pod lists can include environment values. The collector discards raw objects and keeps only names and policy facts. It never requests Secrets or pod logs.

## Connect Kubernetes step by step

1. Have a cluster administrator create a dedicated [ServiceAccount](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/) in an existing namespace. The examples use `evidence` and `oc-reader`. Run these commands against the intended cluster with a trusted kubectl context.

   ```sh
   kubectl -n evidence create serviceaccount oc-reader
   kubectl create clusterrolebinding oc-reader-view --clusterrole=view --serviceaccount=evidence:oc-reader
   kubectl create clusterrole oc-reader-bindings --verb=list --resource=clusterrolebindings.rbac.authorization.k8s.io
   kubectl create clusterrolebinding oc-reader-bindings --clusterrole=oc-reader-bindings --serviceaccount=evidence:oc-reader
   ```

2. The built-in [view ClusterRole](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles) covers namespaces, pods and NetworkPolicies. The last two commands grant just the additional `list` verb on `clusterrolebindings` in `rbac.authorization.k8s.io`. Without it the bindings check has insufficient evidence. Do not grant cluster-admin.
3. In a trusted [kubeconfig](https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/), find the selected cluster’s `server` and the PEM CA file referenced by `certificate-authority`. If embedded, decode `certificate-authority-data` from base64. Use an HTTPS DNS name with an optional port and no path. Private networks are supported for self-hosted clusters. Localhost, IP literals, link-local destinations and redirects are rejected.
4. Issue a [short-lived token](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/) with `kubectl -n evidence create token oc-reader`. Keep it private and rotate it before expiry. In **Connectors** open **Kubernetes**, choose **Connect Kubernetes**, enter the server, CA and token and save. Run the checks and review each permission before enabling a schedule.

## Kubernetes settings

For server-managed configuration set `OPEN_COMPLIANCE_KUBERNETES_WORKSPACE` to the owning workspace ID and `OPEN_COMPLIANCE_KUBERNETES_URL` to the API origin. Set `OPEN_COMPLIANCE_KUBERNETES_CA_FILE` and `OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE` to paths outside the checkout. Add `-f deploy/compose/kubernetes.yaml` to the existing Compose invocation to mount both files read-only. Each run reads them again.

| Check | Evidence and limits |
| --- | --- |
| `kubernetes.cluster-admin-bindings@1` | Names [ClusterRoleBindings](https://kubernetes.io/docs/reference/kubernetes-api/rbac/cluster-role-binding-v1/) referencing cluster-admin, including bootstrap bindings. Review them before changing any grant. |
| `kubernetes.network-policies@1` | Compares [namespaces](https://kubernetes.io/docs/reference/kubernetes-api/core/namespace-v1/) with the complete [NetworkPolicy](https://kubernetes.io/docs/reference/kubernetes-api/networking/network-policy-v1/) list. Presence alone cannot establish traffic isolation. |
| `kubernetes.privileged-pods@1` | Names [pods](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/) with privileged regular, init or ephemeral containers. |
| `kubernetes.pod-security@1` | Checks the explicit [enforce label](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/) for baseline or restricted. Cluster defaults and exemptions are outside the check. |
| `kubernetes.secrets-encryption@1` | Always insufficient evidence. The resource API cannot verify [encryption at rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/). Ask the control plane administrator to verify storage separately. |
