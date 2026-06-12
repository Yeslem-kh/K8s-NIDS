# K8s-NIDS — Suricata + K8s Context in Your SOC

Full-packet NIDS on Kubernetes: every node runs Suricata, every alert is enriched with the actual pod name (not just an IP), and shipped to Wazuh.

---

## Architecture

```
Pod traffic (cali* veth)
        │
        ▼
[traffic-broker DaemonSet]  ← TC mirror → mirror0
        │
        ▼
[suricata DaemonSet]  ← also sniffs eth0
        │  writes eve.json → /var/log/suricata/ (hostPath)
        ▼
[filebeat DaemonSet]
        │  ships to Logstash:5044
        ▼
[logstash Deployment]
        │  k8s-api-watcher sidecar keeps k8s_ips.json fresh (every 5s)
        │  translate filter: src_ip / dest_ip → k8s.src_pod / k8s.dest_pod
        ▼
[wazuh-manager TCP:515]
        │
        ▼
  Wazuh alerts with K8s pod context
```

---

## Components

### 1. traffic-broker (DaemonSet) — `src/traffic-broker.yaml`

Mirrors all pod traffic to a virtual `mirror0` interface so Suricata can see it.

- Runs `privileged` with `hostNetwork: true`
- On start: attaches TC `clsact` qdisc + `mirred` filter to every existing `cali*` interface
- Watches `ip monitor link` for new Calico veth pairs and attaches instantly
- No Suricata restart needed when pods come and go

**Key command:**

```sh
tc filter add dev cali<hash> ingress u32 match u32 0 0 action mirred egress mirror dev mirror0
tc filter add dev cali<hash> egress  u32 match u32 0 0 action mirred egress mirror dev mirror0
```

---

### 2. suricata (DaemonSet) — `src/daemonset.yaml` + `src/configmap.yaml`

- **Namespace:** `net`
- **Init container:** runs `suricata-update` to pull latest rules into an `emptyDir` volume before startup
- **Capabilities:** `NET_ADMIN`, `NET_RAW`, `SYS_NICE`
- **Sniffs two interfaces:**
  - `eth0` — node-level traffic
  - `mirror0` — all pod traffic mirrored by traffic-broker
- **BPF filter** (both interfaces): excludes Logstash (5044) and Wazuh (515) to avoid alert loops
- **Output:** `eve.json` on the node at `/var/log/suricata/` via `hostPath`

**Logged event types:** `alert` (with packet + HTTP body), `http`, `dns`, `tls`, `flow`, `ssh`, `smtp`, `stats`

**Probes:**

- Liveness: checks `/run/suricata/suricata.pid`
- Readiness: checks `/var/log/suricata/eve.json` exists

**Resources:** requests 500m CPU / 1Gi RAM, limits 1000m / 3Gi

---

### 3. filebeat (DaemonSet) — `src/filebeat.yml`

Helm values for the Elastic Filebeat chart.

- Mounts `/var/log/suricata` from the host (read-only)
- Injects `NODE_NAME` from the downward API
- Ships to `logstash-logstash.filebeat.svc.cluster.local:5044`
- RBAC: reads `namespaces`, `nodes`, `pods`, `replicasets`
- **Image:** `docker.elastic.co/beats/filebeat:9.4.0`

---

### 4. logstash (Deployment) — `src/logstash.yaml`

Helm values for the Elastic Logstash chart. Two containers in one pod:

#### Main container — logstash

Pipeline (`logstash.conf`):

1. Receives Filebeat events on `:5044`
2. Parses the raw Suricata JSON from the `message` field
3. `translate` filter maps `src_ip` → `k8s.src_pod` and `dest_ip` → `k8s.dest_pod` using `/shared-data/k8s_ips.json`, refreshed every 5s; unknown IPs get `external_or_node`
4. Forwards to Wazuh Manager on TCP `:515` as `json_lines`

#### Sidecar — k8s-api-watcher (python:3.10-alpine)

Runs `watch_pods.py` (mounted from a separate ConfigMap `k8s-pod-watcher-script`).  
Continuously watches the K8s API and writes:

```json
{
  "10.0.1.23": "default/my-app-6d9f7b-xvz",
  "10.0.1.24": "kube-system/coredns-..."
}
```

to `/shared-data/k8s_ips.json` (shared `emptyDir` volume with Logstash).

This is the **K8s context enrichment** — Suricata only knows IPs; this sidecar converts them to `namespace/pod-name` in real time.

---

### 5. wazuh rules — `src/suricata-wazuh-rules.xml`

Extends Wazuh's built-in Suricata rule (`86601`) with severity tiers:

| Suricata severity | Wazuh level | Label    |
| :---------------: | :---------: | -------- |
|         1         |     13      | Critical |
|         2         |      8      | Warning  |
|         3         |      4      | Info     |

MITRE ATT&CK tag `T1190` (Exploit Public-Facing Application) on level-13 alerts.

---

## Deployment Order

```
1. kubectl apply -f src/traffic-broker.yaml    # mirror pod traffic first
2. kubectl apply -f src/configmap.yaml         # suricata config
3. kubectl apply -f src/daemonset.yaml         # suricata
4. helm install filebeat elastic/filebeat -f src/filebeat.yml -n filebeat
5. helm install logstash elastic/logstash -f src/logstash.yaml -n filebeat
   # (also apply the k8s-pod-watcher-script ConfigMap beforehand)
6. Load suricata-wazuh-rules.xml into Wazuh Manager (/var/ossec/etc/rules/)
```

All Suricata resources live in namespace `net`. Filebeat/Logstash share namespace `filebeat`.

---

## Key Design Decisions

| Decision                                             | Reason                                                                     |
| ---------------------------------------------------- | -------------------------------------------------------------------------- |
| TC mirror instead of `hostNetwork` promiscuous sniff | Captures pod-to-pod traffic that never hits `eth0`                         |
| `mirror0` dummy interface                            | Single aggregation point; no per-interface Suricata restarts               |
| BPF filter excludes 5044 & 515                       | Prevents Filebeat/Wazuh traffic from triggering alerts on itself           |
| Sidecar IP→pod dictionary                            | Avoids coupling Suricata to K8s API; Logstash does enrichment at ship time |
| `refresh_interval: 5` on translate                   | Keeps pod map fresh enough for short-lived pods without hammering the API  |
| `emptyDir` for rules volume                          | Rules are always fetched fresh at pod start; no stale rule risk            |

---

## Quick Debug Commands

```sh
# Check Suricata is sniffing on both interfaces
kubectl -n net logs ds/suricata | grep -E "eth0|mirror0"

# Tail live alerts from a node
kubectl -n net exec -it <suricata-pod> -- tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert")'

# Check traffic-broker mirroring is attached
kubectl -n net exec -it <traffic-broker-pod> -- tc filter show dev eth0 ingress

# Verify Logstash IP→pod enrichment
kubectl -n filebeat exec -it <logstash-pod> -c k8s-api-watcher -- cat /shared-data/k8s_ips.json

# Test Logstash → Wazuh output
kubectl -n filebeat logs <logstash-pod> | grep -i "wazuh\|515"
```
