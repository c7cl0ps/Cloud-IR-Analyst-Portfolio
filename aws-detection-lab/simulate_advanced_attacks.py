#!/usr/bin/env python3
"""
simulate_advanced_attacks.py — Cloud SOC Lab :: advanced multi-platform attacks

Full kill-chain telemetry for three higher-tier scenarios, each in its own
Elasticsearch index + Kibana data view. Every chain includes a benign BASELINE,
INITIAL ACCESS, DISCOVERY, PRIVILEGE ESCALATION / CREDENTIAL ACCESS, DEFENSE
EVASION, IMPACT / EXFIL and BLAST-RADIUS events so the whole path is traceable.

  1. LLMjacking         -> cloudtrail-ai-v1    (AWS CloudTrail / Bedrock)
  2. GCP priv-esc/exfil -> gcp-audit-logs-v1   (GCP Cloud Audit Logs)
  3. Kubernetes escape  -> k8s-audit-logs-v1   (Kubernetes API audit)

Every doc carries analyst convenience fields (@timestamp, source.ip,
event.action, detection_name, mitre_technique, severity, kill_chain, platform).
Local lab only (ES http://localhost:9200, Kibana http://localhost:5601).
"""
import json
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

ES = "http://localhost:9200"
KB = "http://localhost:5601"


def _req(base, method, path, body=None, ndjson=False, xsrf=False):
    headers, data = {}, None
    if body is not None:
        headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
        data = (body if ndjson else json.dumps(body)).encode()
    if xsrf:
        headers["kbn-xsrf"] = "true"
    req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def ts(minutes_ago):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()


COMMON_PROPS = {
    "@timestamp": {"type": "date"},
    "source": {"properties": {"ip": {"type": "ip"}}},
    "event": {"properties": {"action": {"type": "keyword"}}},
    "detection_name": {"type": "keyword"},
    "mitre_technique": {"type": "keyword"},
    "severity": {"type": "keyword"},
    "kill_chain": {"type": "keyword"},
    "platform": {"type": "keyword"},
}


def recreate_index(index, extra_props, flattened):
    props = dict(COMMON_PROPS)
    props.update(extra_props)
    for f in flattened:
        props[f] = {"type": "flattened"}
    mapping = {"settings": {"number_of_shards": 1, "number_of_replicas": 0},
               "mappings": {"dynamic": "true", "properties": props}}
    _req(ES, "DELETE", f"/{index}")
    code, resp = _req(ES, "PUT", f"/{index}", mapping)
    print(f"[index] {index:22s} -> HTTP {code} {resp.get('error', {}).get('reason', 'ok')}")


def bulk(index, docs):
    lines = []
    for d in docs:
        lines.append(json.dumps({"index": {"_index": index}}))
        lines.append(json.dumps(d))
    code, resp = _req(ES, "POST", f"/{index}/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
    errs = [i for i in resp.get("items", []) if i.get("index", {}).get("status", 200) >= 300]
    print(f"[bulk]  {index:22s} -> indexed {len(docs) - len(errs)}/{len(docs)} (errors={len(errs)})")
    if errs:
        print(json.dumps(errs[0], indent=2)[:600])


def create_data_view(title, name):
    body = {"data_view": {"title": title, "name": name, "timeFieldName": "@timestamp"}}
    code, _ = _req(KB, "POST", "/api/data_views/data_view?override=true", body, xsrf=True)
    print(f"[view]  {title:22s} -> HTTP {code}")


# ============================================================ 1. LLMjacking (Amazon Bedrock)
AI_INDEX = "cloudtrail-ai-v1"
AI_ATTACKER_IP = "203.0.113.77"     # external attacker
AI_CORP_IP = "52.94.1.10"           # corporate CI/CD egress (baseline)
AI_KEY = "AKIALLMJACKER0001"        # stolen long-lived key
MODEL = "anthropic.claude-3-sonnet-20240229-v1:0"


def ai_doc(minutes_ago, name, source, severity, detection, mitre, kc,
           src_ip=AI_ATTACKER_IP, user=None, request=None, response=None,
           extra=None, error=None, region="us-east-1"):
    doc = {
        "@timestamp": ts(minutes_ago), "platform": "aws-bedrock",
        "event": {"action": name}, "source": {"ip": src_ip},
        "eventTime": ts(minutes_ago), "eventSource": source, "eventName": name,
        "awsRegion": region, "sourceIPAddress": src_ip,
        "userIdentity": user or {"type": "IAMUser", "userName": "ci-deploy-key",
                                 "accessKeyId": AI_KEY, "accountId": "000000000000"},
        "requestParameters": request or {}, "responseElements": response or {},
        "detection_name": detection, "mitre_technique": mitre, "severity": severity, "kill_chain": kc,
    }
    if extra:
        doc["additionalEventData"] = extra
    if error:
        doc["errorCode"] = error
    return doc


def llmjacking_events():
    e = []
    # BASELINE: the CI key used normally from corporate egress to pull container images
    e.append(ai_doc(220, "GetAuthorizationToken", "ecr.amazonaws.com", "INFO",
                    "Baseline — CI key normal ECR pull", "T1078", "baseline", src_ip=AI_CORP_IP))
    # INITIAL ACCESS: leaked key now used from a brand-new external IP
    e.append(ai_doc(40, "GetCallerIdentity", "sts.amazonaws.com", "MEDIUM",
                    "Initial Access — leaked key used from new IP", "T1078", "initial-access",
                    response={"arn": "arn:aws:iam::000000000000:user/ci-deploy-key"}))
    # DISCOVERY: enumerate the AI estate + the logging posture
    e.append(ai_doc(38, "ListFoundationModels", "bedrock.amazonaws.com", "LOW",
                    "Bedrock Model Enumeration", "T1526", "discovery"))
    e.append(ai_doc(37, "GetModelInvocationLoggingConfiguration", "bedrock.amazonaws.com", "LOW",
                    "Bedrock Logging-Config Recon", "T1526", "discovery"))
    # DEFENSE EVASION: disable Bedrock invocation logging before abuse
    e.append(ai_doc(36, "PutModelInvocationLoggingConfiguration", "bedrock.amazonaws.com", "HIGH",
                    "Bedrock Invocation Logging Disabled", "T1562.008", "defense-evasion",
                    request={"loggingConfig": {"textDataDeliveryEnabled": False,
                                               "cloudWatchConfig": {"logGroupName": None}}}))
    # BLAST RADIUS: raise the token quota + request access to more/other models
    e.append(ai_doc(34, "RequestServiceQuotaIncrease", "servicequotas.amazonaws.com", "HIGH",
                    "Bedrock Quota Increase (expand blast radius)", "T1496", "impact",
                    request={"serviceCode": "bedrock", "quotaCode": "L-TokensPerMinute",
                             "desiredValue": 2000000}))
    e.append(ai_doc(33, "PutUseCaseForModelAccess", "bedrock.amazonaws.com", "MEDIUM",
                    "Bedrock Model-Access Expansion", "T1098", "impact",
                    request={"modelIds": ["anthropic.claude-3-opus", "meta.llama3-70b"]}))
    # IMPACT: the InvokeModel flood (resource hijacking) across two regions
    for m, reg, tok in ((28, "us-east-1", 7900), (26, "us-east-1", 8100), (24, "us-east-1", 8000),
                        (22, "us-west-2", 8200), (20, "us-west-2", 7850), (18, "ap-southeast-2", 8050)):
        e.append(ai_doc(m, "InvokeModel", "bedrock-runtime.amazonaws.com", "HIGH",
                        "LLMjacking — Unauthorized Bedrock InvokeModel", "T1496", "impact",
                        region=reg, request={"modelId": MODEL, "max_tokens": 4096},
                        extra={"inputTokenCount": 1200, "outputTokenCount": tok,
                               "region": reg, "requestId": f"llmjack-{m}"}))
    # PERSISTENCE: mint a fresh backdoor access key for continued access
    e.append(ai_doc(15, "CreateAccessKey", "iam.amazonaws.com", "HIGH",
                    "Persistence — new access key created", "T1098.001", "persistence",
                    request={"userName": "ci-deploy-key"},
                    response={"accessKey": {"accessKeyId": "AKIABACKDOORLLM02"}}))
    return e


# ============================================================ 2. GCP (Cloud Audit Logs)
GCP_INDEX = "gcp-audit-logs-v1"
GCP_ATTACKER_IP = "198.51.100.77"
GCP_CORP_IP = "35.201.10.50"
GCP_PRINCIPAL = "compromised-dev@examplebank-apac.iam.gserviceaccount.com"
GCP_PROJECT = "examplebank-apac-prod"
ATTACKER = "user:attacker@evil-corp.example"


def gcp_doc(minutes_ago, method, service, resource, severity, detection, mitre, kc,
            src_ip=GCP_ATTACKER_IP, principal=None, request=None, response=None):
    return {
        "@timestamp": ts(minutes_ago), "platform": "gcp",
        "event": {"action": method}, "source": {"ip": src_ip}, "timestamp": ts(minutes_ago),
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": service, "methodName": method, "resourceName": resource,
            "authenticationInfo": {"principalEmail": principal or GCP_PRINCIPAL},
            "requestMetadata": {"callerIp": src_ip, "callerSuppliedUserAgent": "google-cloud-sdk/470"},
            "authorizationInfo": [{"permission": method, "granted": True}],
            "request": request or {}, "response": response or {},
        },
        "resource": {"type": service.split(".")[0], "labels": {"project_id": GCP_PROJECT}},
        "detection_name": detection, "mitre_technique": mitre, "severity": severity, "kill_chain": kc,
    }


def gcp_events():
    e = []
    # BASELINE: the dev SA reading app assets from corporate IP (normal)
    e.append(gcp_doc(230, "storage.objects.get", "storage.googleapis.com",
                     f"projects/_/buckets/{GCP_PROJECT}-app-assets/objects/logo.png", "INFO",
                     "Baseline — dev SA normal asset read", "T1078", "baseline", src_ip=GCP_CORP_IP))
    # INITIAL ACCESS: the same SA now used from an external IP
    e.append(gcp_doc(44, "resourcemanager.projects.get", "cloudresourcemanager.googleapis.com",
                     f"projects/{GCP_PROJECT}", "MEDIUM",
                     "Initial Access — SA used from new IP", "T1078.004", "initial-access"))
    # DISCOVERY: enumerate projects/assets
    e.append(gcp_doc(42, "google.cloud.asset.v1.AssetService.SearchAllResources",
                     "cloudasset.googleapis.com", f"projects/{GCP_PROJECT}", "MEDIUM",
                     "GCP Asset Enumeration", "T1526", "discovery"))
    # PRIVILEGE ESCALATION: impersonate a privileged SA, then grant owner
    e.append(gcp_doc(38, "GenerateAccessToken", "iamcredentials.googleapis.com",
                     f"projects/-/serviceAccounts/org-admin-sa@{GCP_PROJECT}.iam.gserviceaccount.com",
                     "HIGH", "SA Impersonation — GenerateAccessToken", "T1134.001", "privilege-escalation",
                     request={"scope": ["https://www.googleapis.com/auth/cloud-platform"], "lifetime": "3600s"}))
    e.append(gcp_doc(36, "SetIamPolicy", "cloudresourcemanager.googleapis.com",
                     f"projects/{GCP_PROJECT}", "CRITICAL",
                     "GCP Privilege Escalation — Owner role granted", "T1098", "privilege-escalation",
                     request={"policy": {"bindings": [
                         {"role": "roles/owner", "members": [ATTACKER]},
                         {"role": "roles/editor", "members": [f"serviceAccount:{GCP_PRINCIPAL}"]}]}}))
    # PERSISTENCE: downloadable SA key
    e.append(gcp_doc(34, "google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com",
                     f"projects/{GCP_PROJECT}/serviceAccounts/org-admin-sa@{GCP_PROJECT}.iam.gserviceaccount.com",
                     "HIGH", "GCP Persistence — Service Account Key created", "T1098.001", "persistence",
                     response={"name": "keys/attacker-persist", "keyType": "USER_MANAGED"}))
    # DEFENSE EVASION: tamper the audit logging sink
    e.append(gcp_doc(32, "google.logging.v2.ConfigServiceV2.UpdateSink", "logging.googleapis.com",
                     f"projects/{GCP_PROJECT}/sinks/org-audit-sink", "HIGH",
                     "GCP Logging Sink Tampering", "T1562.008", "defense-evasion",
                     request={"sink": {"name": "org-audit-sink", "filter": "severity>=ERROR"}}))
    # BLAST RADIUS: enumerate storage + compute now that they are Owner
    e.append(gcp_doc(28, "storage.buckets.list", "storage.googleapis.com",
                     f"projects/{GCP_PROJECT}", "MEDIUM", "GCS Bucket Enumeration", "T1619", "discovery"))
    e.append(gcp_doc(26, "compute.instances.list", "compute.googleapis.com",
                     f"projects/{GCP_PROJECT}/zones/-/instances", "MEDIUM",
                     "Compute Fleet Enumeration", "T1580", "discovery"))
    # LATERAL MOVEMENT: inject an SSH key into a VM via metadata
    e.append(gcp_doc(24, "compute.instances.setMetadata", "compute.googleapis.com",
                     f"projects/{GCP_PROJECT}/zones/australia-southeast1-a/instances/payments-api-1",
                     "HIGH", "Lateral Movement — SSH key injected via instance metadata",
                     "T1098.004", "lateral-movement",
                     request={"items": [{"key": "ssh-keys", "value": "attacker:ssh-rsa AAAA..."}]}))
    # COLLECTION + EXFIL: read sensitive GCS objects
    e.append(gcp_doc(20, "storage.objects.list", "storage.googleapis.com",
                     f"projects/_/buckets/{GCP_PROJECT}-customer-pii", "MEDIUM",
                     "GCS Sensitive-Bucket Enumeration", "T1619", "collection"))
    e.append(gcp_doc(18, "storage.objects.get", "storage.googleapis.com",
                     f"projects/_/buckets/{GCP_PROJECT}-customer-pii/objects/exports/cardholders.csv",
                     "CRITICAL", "GCS Data Exfiltration — sensitive object read", "T1530", "exfiltration"))
    # IMPACT: BigQuery extract job to an attacker-controlled bucket
    e.append(gcp_doc(15, "google.cloud.bigquery.v2.JobService.InsertJob", "bigquery.googleapis.com",
                     f"projects/{GCP_PROJECT}/jobs/extract-exfil", "HIGH",
                     "BigQuery Extract to external bucket", "T1537", "exfiltration",
                     request={"configuration": {"extract": {
                         "destinationUris": ["gs://evil-corp-exfil/txns/*.csv"],
                         "sourceTable": "prod.transactions"}}}))
    return e


# ============================================================ 3. Kubernetes (audit logs)
K8S_INDEX = "k8s-audit-logs-v1"
K8S_POD_IP = "10.1.2.37"        # in-cluster pod IP (baseline)
K8S_EXT_IP = "203.0.113.90"     # attacker driving the stolen token off-cluster
K8S_SA = "system:serviceaccount:prod:webapp-sa"


def k8s_doc(minutes_ago, verb, resource, severity, detection, mitre, kc,
            src_ip, namespace=None, name=None, api_group="", req_obj=None, code=201,
            username=K8S_SA):
    return {
        "@timestamp": ts(minutes_ago), "platform": "kubernetes",
        "event": {"action": f"{verb}:{resource}"}, "source": {"ip": src_ip},
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "RequestResponse",
        "stage": "ResponseComplete", "requestReceivedTimestamp": ts(minutes_ago), "verb": verb,
        "user": {"username": username, "groups": ["system:serviceaccounts", "system:authenticated"]},
        "sourceIPs": [src_ip], "userAgent": "kubectl/v1.29.0",
        "objectRef": {"resource": resource, "namespace": namespace, "name": name, "apiGroup": api_group},
        "responseStatus": {"code": code}, "requestObject": req_obj or {},
        "detection_name": detection, "mitre_technique": mitre, "severity": severity, "kill_chain": kc,
    }


def k8s_events():
    e = []
    # BASELINE: the pod SA doing normal in-cluster reads from its own pod IP
    e.append(k8s_doc(240, "get", "configmaps", "INFO", "Baseline — in-cluster SA config read",
                     "T1078", "baseline", K8S_POD_IP, namespace="prod", name="webapp-config", code=200))
    e.append(k8s_doc(238, "get", "pods", "INFO", "Baseline — SA lists own namespace",
                     "T1078", "baseline", K8S_POD_IP, namespace="prod", code=200))
    # INITIAL ACCESS: the SA token now used from OUTSIDE the cluster; attacker enumerates its rights
    e.append(k8s_doc(40, "create", "selfsubjectrulesreviews", "MEDIUM",
                     "Initial Access — token used off-cluster, 'can-i --list'", "T1087", "initial-access",
                     K8S_EXT_IP, api_group="authorization.k8s.io", code=201))
    # DISCOVERY: cluster-wide recon
    e.append(k8s_doc(38, "list", "pods", "MEDIUM", "Kubernetes Cluster Reconnaissance (all namespaces)",
                     "T1613", "discovery", K8S_EXT_IP, code=200))
    e.append(k8s_doc(37, "list", "nodes", "MEDIUM", "Node Enumeration", "T1613", "discovery",
                     K8S_EXT_IP, code=200))
    # CREDENTIAL ACCESS: read secrets cluster-wide, request another SA's token
    e.append(k8s_doc(34, "list", "secrets", "HIGH", "Pod SA Secret Access (cluster-wide, off-cluster)",
                     "T1552.007", "credential-access", K8S_EXT_IP, code=200))
    e.append(k8s_doc(32, "create", "serviceaccounts/token", "HIGH",
                     "Service Account Token Request (token theft)", "T1528", "credential-access",
                     K8S_EXT_IP, namespace="kube-system", name="deployer", code=201))
    # PRIVILEGE ESCALATION: bind the namespaced SA to cluster-admin
    e.append(k8s_doc(28, "create", "clusterrolebindings", "CRITICAL",
                     "K8s Privilege Escalation — cluster-admin bound to SA", "T1098", "privilege-escalation",
                     K8S_EXT_IP, name="webapp-sa-admin", api_group="rbac.authorization.k8s.io",
                     req_obj={"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                              "subjects": [{"kind": "ServiceAccount", "name": "webapp-sa", "namespace": "prod"}]}))
    # EXECUTION / ESCAPE: privileged pod mounting host root, then exec into it
    e.append(k8s_doc(25, "create", "pods", "CRITICAL", "Container Escape — privileged pod with hostPath /",
                     "T1611", "execution", K8S_EXT_IP, namespace="prod", name="debug-escape",
                     req_obj={"spec": {"hostPID": True, "containers": [
                         {"name": "x", "image": "alpine", "securityContext": {"privileged": True},
                          "volumeMounts": [{"name": "host", "mountPath": "/host"}]}],
                         "volumes": [{"name": "host", "hostPath": {"path": "/"}}]}}))
    e.append(k8s_doc(23, "create", "pods/exec", "HIGH", "Exec into privileged pod (hands on node)",
                     "T1609", "execution", K8S_EXT_IP, namespace="prod", name="debug-escape", code=101))
    # BLAST RADIUS: read kube-system secrets (cloud creds / bootstrap tokens) + pivot to node/cloud
    e.append(k8s_doc(20, "get", "secrets", "CRITICAL", "kube-system Secret Theft (cloud creds / tokens)",
                     "T1552.007", "impact", K8S_EXT_IP, namespace="kube-system", name="cloud-provider-key", code=200))
    e.append(k8s_doc(18, "get", "nodes/proxy", "HIGH", "Node Kubelet / metadata pivot",
                     "T1552.005", "impact", K8S_EXT_IP, name="gke-node-pool-1-abc", code=200))
    # PERSISTENCE: deploy a DaemonSet to run on every node
    e.append(k8s_doc(15, "create", "daemonsets", "HIGH", "Persistence — DaemonSet on all nodes",
                     "T1543", "persistence", K8S_EXT_IP, namespace="kube-system", name="node-agent",
                     api_group="apps"))
    return e


# ============================================================ main
def main():
    print("=== Advanced multi-platform attack simulation (full kill chains) ===\n")
    recreate_index(AI_INDEX,
                   extra_props={"eventSource": {"type": "keyword"}, "eventName": {"type": "keyword"},
                                "awsRegion": {"type": "keyword"}, "errorCode": {"type": "keyword"}},
                   flattened=["userIdentity", "requestParameters", "responseElements", "additionalEventData"])
    bulk(AI_INDEX, llmjacking_events())
    create_data_view("cloudtrail-ai-*", "LLMjacking (Bedrock)")

    recreate_index(GCP_INDEX, extra_props={"timestamp": {"type": "date"}},
                   flattened=["protoPayload", "resource"])
    bulk(GCP_INDEX, gcp_events())
    create_data_view("gcp-audit-logs-*", "GCP Audit Logs")

    recreate_index(K8S_INDEX,
                   extra_props={"verb": {"type": "keyword"}, "requestReceivedTimestamp": {"type": "date"},
                                "sourceIPs": {"type": "ip"}},
                   flattened=["user", "objectRef", "responseStatus", "requestObject"])
    bulk(K8S_INDEX, k8s_events())
    create_data_view("k8s-audit-logs-*", "Kubernetes Audit Logs")

    print("\n=== counts ===")
    for idx in (AI_INDEX, GCP_INDEX, K8S_INDEX):
        _, r = _req(ES, "GET", f"/{idx}/_count")
        print(f"  {idx:22s} {r.get('count')}")
    print("\nData views: cloudtrail-ai-*, gcp-audit-logs-*, k8s-audit-logs-*")


if __name__ == "__main__":
    main()
