# OpenSentinel Helm Chart

Official Kubernetes Helm Chart for **OpenSentinel**, engineered in South Africa by **[Azanian Eagle](https://azanianeagle.co.za)** (`https://opensentinel.azanianeagle.co.za/`) for resilient, zero-downtime deployment of privacy-first bot protection.

## Production Hardening & High-Availability Features

- **Zero-Downtime Rolling Upgrades:** Configures `maxUnavailable: 0`, `PodDisruptionBudget` (`minAvailable: 2`), `topologySpreadConstraints`, and dedicated `startupProbe`, `livenessProbe`, and `readinessProbe`.
- **Multi-Replica Shared State:** Supports Redis or Valkey (`redis.url` / `REDIS_URL` Secret) so challenges, rate limits, and one-time token redemptions stay synchronised across all replicas scaled by HPA.
- **Least-Privilege Container Security:** Runs as non-root UID `10001` with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault`, and all Linux capabilities dropped.
- **Observability & Accurate Alerting:** Ships `ServiceMonitor` and `PrometheusRule` alerts for `/readyz` failures (`opensentinel_readiness_failed_total`), elevated p99 latency, bot traffic surges, and token replay spikes.
- **ExternalSecrets Operator Integration:** Optionally pulls `PAYLOAD_SECRET_KEY`, `NODE_PRIVATE_KEY`, and `REDIS_URL` from Vault, AWS Secrets Manager, or Azure Key Vault.

## Quickstart Installation

```bash
helm install opensentinel k8s/helm/opensentinel \
  --set image.tag="1.2.0" \
  --set redis.url="redis://valkey.default.svc.cluster.local:6379"
```

## Key Parameters (`values.yaml`)

| Parameter | Description | Default |
|---|---|---|
| `replicaCount` | Initial backend pod replicas | `3` |
| `image.tag` | Immutable container image release tag | `"1.2.0"` |
| `image.pullPolicy` | Container image pull policy | `IfNotPresent` |
| `podDisruptionBudget.minAvailable` | Minimum available pods during voluntary disruptions | `2` |
| `autoscaling.minReplicas` / `maxReplicas` | HPA scaling bounds | `3` / `10` |
| `podSecurityContext.runAsNonRoot` | Enforce non-root UID `10001` execution | `true` |
| `securityContext.readOnlyRootFilesystem` | Enforce immutable root filesystem | `true` |
| `redis.url` | Shared Redis/Valkey URI for multi-replica state | `""` |

## Licence

MIT — Engineered in South Africa by [Azanian Eagle](https://azanianeagle.co.za).
