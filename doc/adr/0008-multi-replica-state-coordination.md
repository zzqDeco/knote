# ADR 0008: Multi-Replica HA Gateway State Coordination

- Status: Accepted
- Date: 2026-12-25
- Related: [ADR 0005](0005-online-mcp-first-and-pure-go-hybrid.md), [ADR 0007](0007-remove-tui-and-eino-runtime.md)

## Context

Prior to this ADR, `internal/gateway.ScopeManager` held authorization revision epochs, resource retirement sets, and query-cache invalidations strictly in process memory, and `PrincipalRateLimiter` tracked token buckets locally per process. Running two or more `knote serve` replicas behind a load balancer risked serving stale cached evidence on Replica B after `/v1/admin/revoke` or `/v1/admin/refresh` landed on Replica A, and scaled effective per-principal RPM linearly with replica count.

At the same time, ADR 0007 committed `knote` to staying a lean, 100% pure-Go (`CGO_ENABLED=0`) static binary with only three direct external module dependencies (`github.com/openfga/go-sdk`, `gopkg.in/yaml.v3`, `golang.org/x/sys`) and zero Redis/database SDK bloat.

## Decision

1. **Pluggable, Content-Free `StateCoordinator` & `DistributedRateLimiter` Contracts (`internal/gateway`)**:
   - Define `ClusterState` (`version: 1`, `store_id`, `authorization_model_id`, `tenant_id`, `knowledge_base_id`, `projection_version`, `acl_watermark`, monotonic `cluster_epoch`, canonical `retired_resources`, bounded `recent_revocations` capped at 64 epochs, `updated_at`) — containing zero document bodies, titles, queries, or principal identifiers.
   - Define `StateCoordinator` (`Bootstrap`, `Load`, `PublishRefresh`, `PublishRevoke`, `Close`) and `DistributedRateLimiter` (`Allow`).

2. **Two Zero-New-Dependency Implementations**:
   - **`FileStateCoordinator` (`KNOTE_CLUSTER_STATE_PATH`)**: Coordinates replicas sharing a POSIX/SMB/NFS volume using cross-platform OS exclusive file locks (`syscall.Flock` on Unix, `golang.org/x/sys/windows.LockFileEx` + `MoveFileEx` on Windows), symlink refusal (`os.Lstat`), and atomic temp-sync-replace JSON writes.
   - **`RedisStateCoordinator` (`KNOTE_CLUSTER_REDIS_URL`)**: Implements a minimal, bounded Go stdlib RESP2 client over `net.Dialer` + `crypto/tls` + `bufio.Reader` (`redis://` and `rediss://`, `AUTH`, `SELECT`, `WATCH`/`MULTI`/`EXEC` optimistic CAS with up to 16 retries, and SHA-256-hashed principal `INCR`/`PEXPIRE` distributed rate limiting so raw principal IDs never appear in Redis keys).

3. **Fail-Closed `ScopeManager` & HTTP Gateway Integration**:
   - Replicas bootstrap onto the shared `ClusterState` at startup (verifying `store_id` and `authorization_model_id` match) and jump directly from local epoch `1` to `state.ClusterEpoch` while replaying retired resources and rotating local `QueryCache` epochs.
   - `BeginRequest`, `FinishRequest`, and `Status` synchronize cluster state on a bounded interval (`KNOTE_CLUSTER_SYNC_INTERVAL`, default `50ms`), failing closed immediately (`ErrProtectedContentUnavailable` on `/mcp`, HTTP `503` on `/healthz`, and HTTP `503` `rate_limiter_unavailable` when distributed rate limiting cannot reach Redis).
   - `KNOTE_CLUSTER_STATE_PATH` and `KNOTE_CLUSTER_REDIS_URL` are mutually exclusive; leaving both unset preserves zero-config single-process mode.

## Consequences

- Multi-replica `knote serve` deployments propagate `/v1/admin/revoke`, global `--retire`, and `/v1/admin/refresh` across every replica deterministically and fail closed during coordinator outages.
- `go.mod` retains its exact three direct external dependencies with zero new third-party modules added.
- Replicas running against a shared `ClusterState` must still mount or sync the target immutable artifact bundle (`artifacts/bundles/<projection_version>`); any lagging replica automatically reports `scope_in_sync: false` (`/healthz` `503`) and fails closed on `/mcp` until its local bundle catches up.
