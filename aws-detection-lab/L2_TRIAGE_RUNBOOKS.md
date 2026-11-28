# Cloud SOC Lab — Level 2 Triage Runbooks (Advanced Scenarios)

End-to-end L2 triage for three advanced, multi-platform attacks simulated by
`simulate_advanced_attacks.py`. Each scenario is a full kill chain
(baseline → initial access → discovery → privilege escalation / credential
access → defense evasion → impact / exfiltration → blast radius → persistence)
indexed into its own Elasticsearch index + Kibana data view.

| Scenario | Index | Kibana data view | Native telemetry |
|---|---|---|---|
| LLMjacking (Amazon Bedrock) | `cloudtrail-ai-v1` | `cloudtrail-ai-*` | AWS CloudTrail |
| GCP privilege escalation & exfil | `gcp-audit-logs-v1` | `gcp-audit-logs-*` | GCP Cloud Audit Logs |
| Kubernetes cluster escape | `k8s-audit-logs-v1` | `k8s-audit-logs-*` | Kubernetes API audit |

**Suggested Discover columns:** `kill_chain`, `event.action`, `severity`, `source.ip`, `detection_name`.

**The L2 golden rule across all three:** the credential/identity itself is not the
anomaly — the *context* around it is (new source IP, disabled logging, privilege
jump, off-baseline behaviour). Your first move is always: **take the one identity
(key / service account / token) and pull its entire timeline, then read it against
its baseline.** The `kill_chain: baseline` row in each data view exists so you can
show "here is normal, here is the deviation."

L2 flow for every scenario: **confirm → scope (blast radius) → contain.**

---

## 1. LLMjacking — `cloudtrail-ai-*`

**Attack path:** leaked CI key → used from a new IP → disable Bedrock invocation
logging → raise token quota / unlock more models → `InvokeModel` flood across
regions → mint a backdoor access key.

**Why it matters:** the most cloud-relevant AI attack — stolen credentials abused
to run expensive hosted LLMs on the victim's account (huge bills, victim infra as
a free AI proxy). Surfaces entirely in cloud API/billing telemetry. MITRE T1496
(Resource Hijacking), T1562.008 (impair defenses).

| Stage | Log (`event.action`) | What to look for **vs baseline** | Immediate response |
|---|---|---|---|
| Baseline | `GetAuthorizationToken` (ECR) | Key `AKIALLMJACKER0001` from corp IP `52.94.1.10` pulling images — **normal**. Record baseline IP / UA / service set. | — |
| Initial access | `GetCallerIdentity` | Same key now from **`203.0.113.77`** (never-seen IP) calling STS "who am I" — CI keys don't self-introspect. | Flag the key; pull all events for `userIdentity.accessKeyId: AKIALLMJACKER0001`. |
| Discovery | `ListFoundationModels`, `GetModelInvocationLoggingConfiguration` | A deploy key **enumerating Bedrock models** and checking whether invocation logging is on — baseline key never touches Bedrock. | Raise severity; the logging-config check is a pre-evasion tell. |
| Defense evasion | `PutModelInvocationLoggingConfiguration` | `requestParameters.loggingConfig.textDataDeliveryEnabled: false` — **Bedrock logging blinded**. | **Re-enable invocation logging.** This confirms the incident. |
| Blast radius | `RequestServiceQuotaIncrease` (`L-TokensPerMinute` → 2,000,000), `PutUseCaseForModelAccess` | Quota raised to 2M tokens/min and access requested to **Opus / Llama-70B** — scaling the abuse and the bill. | Revert the quota request; record cost exposure. |
| Impact | `InvokeModel` ×6 | A **burst** on `claude-3-sonnet` across **us-east-1, us-west-2, ap-southeast-2** (multi-region evades per-region alerts); `additionalEventData.outputTokenCount ~8000` each. Baseline = zero InvokeModel. | Compute token spend; this is the hijack. |
| Persistence | `CreateAccessKey` (`AKIABACKDOORLLM02`) | A new access key minted for the user → continued access after you rotate the first. | **Delete the new key too.** |

**Containment order:** (1) deactivate/delete **both** access keys; (2) re-enable
Bedrock logging; (3) revert quota increase & model-access requests; (4) scope token
spend across all three regions; (5) hunt how the key leaked (git history, CI logs,
`.env`).
**Lesson:** rotating the stolen key is not enough — a second key already exists.

---

## 2. GCP Privilege Escalation & Exfiltration — `gcp-audit-logs-*`

**Attack path:** compromised SA from a new IP → impersonate the org-admin SA →
grant self `roles/owner` → persist (SA key) → tamper the logging sink → enumerate
storage/compute → inject an SSH key → exfil GCS + a BigQuery extract.

**Pivot fields:** `protoPayload.methodName`, `protoPayload.authenticationInfo.principalEmail`,
`protoPayload.requestMetadata.callerIp` (`source.ip`).

| Stage | Log (`methodName`) | What to look for **vs baseline** | Immediate response |
|---|---|---|---|
| Baseline | `storage.objects.get` | `compromised-dev@…` reading app-assets from corp IP `35.201.10.50` — normal dev activity. | — |
| Initial access | `resourcemanager.projects.get` | Same SA now from **`198.51.100.77`**. A service account from a new IP/ASN is the core GCP tell (SAs don't travel). | Correlate every event for that `principalEmail`. |
| Discovery | `SearchAllResources`, `storage.buckets.list`, `compute.instances.list` | Broad asset/resource enumeration a dev SA never performs. | Raise severity. |
| Priv-esc | `GenerateAccessToken` → `SetIamPolicy` | Impersonates **`org-admin-sa`**, then `request.policy.bindings` adds **`roles/owner` → `attacker@evil-corp`**. External principal as Owner = critical. | **Remove the owner binding.** This confirms the incident. |
| Persistence | `CreateServiceAccountKey` | A **user-managed key** on the org-admin SA — survives session revocation. | **Delete the key.** |
| Defense evasion | `UpdateSink` | Audit sink filter narrowed to `severity>=ERROR` → drops the INFO/NOTICE audit trail. | Restore the sink filter. |
| Lateral movement | `compute.instances.setMetadata` | An **`ssh-keys`** item injected into `payments-api-1` metadata = instance login path. | Remove the key; isolate the VM. |
| Collection / exfil | `storage.objects.list` → `storage.objects.get` on `…-customer-pii/exports/cardholders.csv` | Sensitive-bucket read by a now-Owner identity, external `source.ip`. | Scope what was read. |
| Impact | `bigquery…InsertJob` | `configuration.extract.destinationUris: gs://evil-corp-exfil/…` — **table extract to an attacker bucket**. | **Block egress / revoke — bulk exfil.** |

**Containment order:** (1) disable the compromised SA + revoke its keys/tokens;
(2) remove the Owner binding and any attacker principals; (3) delete the persistence
SA key; (4) restore the log sink; (5) pull the injected SSH key + isolate
`payments-api-1`; (6) scope GCS + BigQuery egress.
**Blast radius:** once Owner is granted, assume **project-wide** compromise — and
**org-wide** if the `SetIamPolicy` `resourceName` was at folder/org level (check it).

---

## 3. Kubernetes Cluster Escape — `k8s-audit-logs-*`

**Attack path:** pod SA token used off-cluster → enumerate rights → steal secrets →
bind `cluster-admin` → launch a privileged pod mounting host root → exec to the node
→ read kube-system secrets / node metadata → DaemonSet persistence.

**Pivot fields:** `verb`, `objectRef.resource`, `user.username`, `source.ip` / `sourceIPs`.

| Stage | Log (`event.action`) | What to look for **vs baseline** | Immediate response |
|---|---|---|---|
| Baseline | `get:configmaps`, `get:pods` | `webapp-sa` from **in-cluster pod IP `10.1.2.37`**, own namespace only — normal. | — |
| Initial access | `create:selfsubjectrulesreviews` | Same SA from **external `203.0.113.90`** running `kubectl auth can-i --list`. A namespaced SA token used **off-cluster** is the anomaly; SAs run inside pods. | Flag the SA; pull all events for `user.username: system:serviceaccount:prod:webapp-sa`. |
| Discovery | `list:pods` (all ns), `list:nodes` | Cluster-wide listing — baseline SA only reads its own namespace. | Raise severity. |
| Credential access | `list:secrets`, `create:serviceaccounts/token` | Reading secrets **cluster-wide**, and requesting another SA's token (`kube-system/deployer`). | Begin rotating exposed secrets. |
| Priv-esc | `create:clusterrolebindings` | `requestObject.roleRef.name: cluster-admin` bound to `webapp-sa` — **the escalation**. | **Delete the ClusterRoleBinding.** Confirms the incident. |
| Execution / escape | `create:pods` → `create:pods/exec` | Pod spec `privileged: true` + `hostPath: /` mounted → then `exec` into it = **hands on the node filesystem**. | **Delete the pod; cordon/drain the node.** |
| Blast radius | `get:secrets` (kube-system `cloud-provider-key`), `get:nodes/proxy` | Reading **cloud-provider credentials** and hitting the kubelet/metadata → pivot from cluster back into the **cloud account**. | **Rotate the cloud-provider credential**; treat the cloud account as implicated. |
| Persistence | `create:daemonsets` (kube-system) | A DaemonSet runs the attacker's container on **every node**. | Delete the DaemonSet; audit all nodes. |

**Containment order:** (1) delete the ClusterRoleBinding + privileged pod + DaemonSet;
(2) revoke the `webapp-sa` token (delete/rotate the SA, bounce the pod); (3) cordon/drain
and rebuild the touched node; (4) **rotate every secret the token could read, especially
the kube-system cloud-provider key**; (5) network-restrict the API server (no off-cluster
SA tokens).
**Blast radius:** a namespaced pod token reached `cluster-admin` and then the node — so
the blast radius is the **whole cluster plus the cloud credentials stored in it.**

---

## Reproduce

```bash
docker compose up -d
python simulate_advanced_attacks.py   # indexes all three + creates data views
```

Then in Kibana → Discover, select the data view, set the time to **Last 24 hours**,
add the columns above, and walk each `kill_chain` stage in order.

> Lab only — all telemetry is synthetic and generated against local mock
> infrastructure. No real cloud environment is involved.
