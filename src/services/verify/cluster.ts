import type { IdentityClusterRow, UserRow } from '../../types/domain';

/**
 * D1-backed Union-Find over `identity_clusters`.
 *
 * Each row is a node. The root of a set is the row where `parent_id` points to
 * its own `person_id`. All cluster-level properties (banned state / reason)
 * live on the root.
 */

const MAX_ROOT_HOPS = 32;
const MAX_UNION_ATTEMPTS = 5;
const IN_CHUNK_SIZE = 50;
const CLUSTER_COLUMNS =
  'person_id, parent_id, is_banned, ban_reason, created_at, updated_at';

export interface ClusterMembers {
  root: IdentityClusterRow | null;
  users: UserRow[];
}

function chunkArray<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

function selectCluster(
  db: D1Database,
  personId: string,
): Promise<IdentityClusterRow | null> {
  return db
    .prepare(
      `SELECT ${CLUSTER_COLUMNS} FROM identity_clusters WHERE person_id = ?`,
    )
    .bind(personId)
    .first<IdentityClusterRow>();
}

/**
 * Resolve `personId` to the canonical root of its cluster.
 *
 * Follows `parent_id` links (max 32 hops to guard against cycles), then
 * compresses every traversed path directly onto the root.
 */
export async function findRoot(
  db: D1Database,
  personId: string,
): Promise<IdentityClusterRow | null> {
  const start = await selectCluster(db, personId);
  if (!start) return null;

  const visited = new Set<string>([start.person_id]);
  let current = start;

  for (
    let hops = 0;
    hops < MAX_ROOT_HOPS && current.parent_id !== current.person_id;
    hops++
  ) {
    const parent = await selectCluster(db, current.parent_id);

    // Dangling parent pointer: treat the last existing node as the root.
    if (!parent) break;

    if (visited.has(parent.person_id)) {
      // Cycle: break it by promoting the revisited node to root.
      current = parent;
      break;
    }

    visited.add(parent.person_id);
    current = parent;
  }

  const rootPersonId = current.person_id;

  // Path compression (best effort: a failed write must not fail verification).
  const toCompress = [...visited].filter((id) => id !== rootPersonId);
  if (toCompress.length > 0) {
    try {
      await db.batch(
        toCompress.map((id) =>
          db
            .prepare(
              'UPDATE identity_clusters SET parent_id = ? WHERE person_id = ?',
            )
            .bind(rootPersonId, id),
        ),
      );
    } catch {
      // Ignore: correctness is preserved by the traversal itself.
    }
  }

  // Normalize a dangling / cyclic root so future lookups are single-hop.
  if (current.parent_id !== rootPersonId) {
    await db
      .prepare(
        'UPDATE identity_clusters SET parent_id = ?, updated_at = ? WHERE person_id = ?',
      )
      .bind(rootPersonId, Date.now(), rootPersonId)
      .run();
    current = { ...current, parent_id: rootPersonId };
  }

  return current;
}

/**
 * Return the root cluster for `personId`, creating a singleton cluster when the
 * person has never been seen before.
 */
export async function ensureCluster(
  db: D1Database,
  personId: string,
  now: number = Date.now(),
): Promise<IdentityClusterRow> {
  const existing = await findRoot(db, personId);
  if (existing) return existing;

  await db
    .prepare(
      `INSERT OR IGNORE INTO identity_clusters
         (person_id, parent_id, is_banned, ban_reason, created_at, updated_at)
       VALUES (?, ?, 0, NULL, ?, ?)`,
    )
    .bind(personId, personId, now, now)
    .run();

  const created = await findRoot(db, personId);
  if (created) return created;

  // Last-resort fallback (e.g. a concurrent writer removed the row).
  return {
    person_id: personId,
    parent_id: personId,
    is_banned: 0,
    ban_reason: null,
    created_at: now,
    updated_at: now,
  };
}

function updateChanges(result: { meta?: { changes?: number } | null }): number {
  return Number(result.meta?.changes ?? 0);
}

/**
 * Merge the clusters containing `personIdA` and `personIdB`.
 *
 * Canonical root selection prefers an already-banned root, then the
 * lexicographically smaller `person_id` for determinism. Rows referencing the
 * merged child via `users.person_id` / `device_tokens.person_id` /
 * `fingerprint_records.person_id` are repointed at the canonical `person_id`.
 *
 * Every mutation is guarded by the root's `updated_at` (optimistic lock) so a
 * concurrent ban/union is detected instead of silently overwritten. On a lost
 * race the roots are re-fetched and the operation is retried.
 */
export async function unionClusters(
  db: D1Database,
  personIdA: string,
  personIdB: string,
  banReason?: string,
  now: number = Date.now(),
): Promise<IdentityClusterRow> {
  // A retry may resume after the merge half-committed (the merged node was
  // reparented but the canonical row update lost its race). Carry the ban
  // forward so the retry can still apply it to the now-canonical root.
  let pendingBan = false;
  let pendingBanReason: string | null = null;

  for (let attempt = 0; attempt < MAX_UNION_ATTEMPTS; attempt++) {
    const rootA = await ensureCluster(db, personIdA, now);
    const rootB = await ensureCluster(db, personIdB, now);

    const shouldBan: boolean =
      pendingBan ||
      rootA.is_banned === 1 ||
      rootB.is_banned === 1 ||
      Boolean(banReason);
    const effectiveBanReason: string | null = shouldBan
      ? (pendingBanReason ??
        banReason ??
        rootA.ban_reason ??
        rootB.ban_reason ??
        null)
      : null;

    // Advance `updated_at` on mutation so concurrent writers holding the old
    // value fail their conditional update.
    const nextUpdatedAt = Math.max(
      now,
      rootA.updated_at + 1,
      rootB.updated_at + 1,
    );

    if (rootA.person_id === rootB.person_id) {
      if (
        shouldBan &&
        (!rootA.is_banned || rootA.ban_reason !== effectiveBanReason)
      ) {
        const updated = await db
          .prepare(
            'UPDATE identity_clusters SET is_banned = 1, ban_reason = ?, updated_at = ? WHERE person_id = ? AND parent_id = ? AND updated_at = ?',
          )
          .bind(
            effectiveBanReason,
            nextUpdatedAt,
            rootA.person_id,
            rootA.parent_id,
            rootA.updated_at,
          )
          .run();
        if (updateChanges(updated) === 0) continue;

        return {
          ...rootA,
          is_banned: 1,
          ban_reason: effectiveBanReason,
          updated_at: nextUpdatedAt,
        };
      }
      return rootA;
    }

    let canonical = rootA;
    let merged = rootB;

    if (rootB.is_banned === 1 && rootA.is_banned === 0) {
      canonical = rootB;
      merged = rootA;
    } else if (
      rootB.is_banned === rootA.is_banned &&
      rootB.person_id < rootA.person_id
    ) {
      canonical = rootB;
      merged = rootA;
    }

    // Win the optimistic lock on the merged node *before* touching any child
    // table. D1 does not roll a batch back when a guarded UPDATE matches zero
    // rows, so including the repointing updates in the same batch as this
    // check would leave `users` / `device_tokens` / `fingerprint_records`
    // repointed even when the merge itself lost the race.
    const mergedUpdate = await db
      .prepare(
        'UPDATE identity_clusters SET parent_id = ?, is_banned = ?, ban_reason = ?, updated_at = ? WHERE person_id = ? AND parent_id = ? AND updated_at = ?',
      )
      .bind(
        canonical.person_id,
        shouldBan ? 1 : 0,
        effectiveBanReason,
        nextUpdatedAt,
        merged.person_id,
        merged.parent_id,
        merged.updated_at,
      )
      .run();

    if (updateChanges(mergedUpdate) === 0) {
      // Nothing was written: retry from fresh roots.
      continue;
    }

    const results = await db.batch([
      db
        .prepare(
          'UPDATE identity_clusters SET is_banned = ?, ban_reason = ?, updated_at = ? WHERE person_id = ? AND parent_id = ? AND updated_at = ?',
        )
        .bind(
          shouldBan ? 1 : 0,
          effectiveBanReason,
          nextUpdatedAt,
          canonical.person_id,
          canonical.parent_id,
          canonical.updated_at,
        ),
      db
        .prepare('UPDATE users SET person_id = ? WHERE person_id = ?')
        .bind(canonical.person_id, merged.person_id),
      db
        .prepare('UPDATE device_tokens SET person_id = ? WHERE person_id = ?')
        .bind(canonical.person_id, merged.person_id),
      db
        .prepare('UPDATE fingerprint_records SET person_id = ? WHERE person_id = ?')
        .bind(canonical.person_id, merged.person_id),
    ]);

    // The merged node now points at the canonical root, so the child rows are
    // consistently repointed either way. If the canonical update lost its own
    // race, retry to re-apply the ban / reason against the new root state.
    const canonicalUpdate = results[0];
    if (!canonicalUpdate || updateChanges(canonicalUpdate) === 0) {
      pendingBan = shouldBan;
      pendingBanReason = effectiveBanReason;
      continue;
    }

    return {
      ...canonical,
      parent_id: canonical.person_id,
      is_banned: shouldBan ? 1 : 0,
      ban_reason: effectiveBanReason,
      updated_at: nextUpdatedAt,
    };
  }

  throw new Error(
    'unionClusters: optimistic lock retries exhausted (concurrent cluster updates)',
  );
}

/** Ban the whole cluster that contains `personId`. */
export async function banCluster(
  db: D1Database,
  personId: string,
  reason: string,
  now: number = Date.now(),
): Promise<void> {
  const root = await ensureCluster(db, personId, now);
  await db
    .prepare(
      'UPDATE identity_clusters SET is_banned = 1, ban_reason = ?, updated_at = ? WHERE person_id = ?',
    )
    .bind(reason, now, root.person_id)
    .run();
}

/** Clear a cluster ban. No-op when the cluster does not exist. */
export async function unbanCluster(
  db: D1Database,
  personId: string,
  now: number = Date.now(),
): Promise<void> {
  for (let attempt = 0; attempt < MAX_UNION_ATTEMPTS; attempt++) {
    const root = await findRoot(db, personId);
    if (!root) return;

    // The root holds the cluster-level ban, but a child row may still carry a
    // stale `is_banned = 1` from an earlier merge. Clear every node in the
    // cluster so no member inherits a ban through a stale row.
    const personIds = new Set<string>([root.person_id]);
    let frontier: string[] = [root.person_id];

    while (frontier.length > 0) {
      const next: string[] = [];

      for (const chunk of chunkArray(frontier, IN_CHUNK_SIZE)) {
        const placeholders = chunk.map(() => '?').join(', ');
        const rows = await db
          .prepare(
            `SELECT person_id FROM identity_clusters WHERE parent_id IN (${placeholders})`,
          )
          .bind(...chunk)
          .all<{ person_id: string }>();

        for (const row of rows.results ?? []) {
          if (personIds.has(row.person_id)) continue;
          personIds.add(row.person_id);
          next.push(row.person_id);
        }
      }

      frontier = next;
    }

    const nextUpdatedAt = Math.max(now, root.updated_at + 1);
    const statements: D1PreparedStatement[] = [
      db
        .prepare(
          'UPDATE identity_clusters SET is_banned = 0, ban_reason = NULL, updated_at = ? WHERE person_id = ? AND updated_at = ?',
        )
        .bind(nextUpdatedAt, root.person_id, root.updated_at),
    ];

    const descendants = [...personIds].filter(
      (id) => id !== root.person_id,
    );
    for (const chunk of chunkArray(descendants, IN_CHUNK_SIZE)) {
      const placeholders = chunk.map(() => '?').join(', ');
      // Guard each child clear on the root update in statement 0 having won the
      // optimistic lock. D1 runs a batch in order and treats a zero-row UPDATE
      // as success, so without this guard a concurrent ban that bumped the root
      // would still have its stale child flags cleared.
      statements.push(
        db
          .prepare(
            `UPDATE identity_clusters SET is_banned = 0, ban_reason = NULL, updated_at = ? WHERE person_id IN (${placeholders}) AND EXISTS (SELECT 1 FROM identity_clusters AS guard WHERE guard.person_id = ? AND guard.updated_at = ?)`,
          )
          .bind(nextUpdatedAt, ...chunk, root.person_id, nextUpdatedAt),
      );
    }

    const results = await db.batch(statements);
    const rootUpdate = results[0];
    if (rootUpdate && updateChanges(rootUpdate) === 1) {
      return;
    }

    // Lost the race: a concurrent union/ban changed the root first. Nothing was
    // cleared (the guarded child statements were no-ops), so retry fresh.
  }

  throw new Error(
    'unbanCluster: optimistic lock retries exhausted (concurrent cluster updates)',
  );
}

/**
 * List every user row that belongs to the cluster rooted at `personId`.
 *
 * Descendant clusters are discovered breadth-first (roots have
 * `parent_id = person_id`, so the root row matches its own `parent_id` query
 * but is de-duplicated by the visited set).
 */
export async function getClusterMembers(
  db: D1Database,
  personId: string,
): Promise<ClusterMembers> {
  const root = await findRoot(db, personId);
  if (!root) return { root: null, users: [] };

  const personIds = new Set<string>([root.person_id]);
  let frontier: string[] = [root.person_id];

  while (frontier.length > 0) {
    const next: string[] = [];

    for (const chunk of chunkArray(frontier, IN_CHUNK_SIZE)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = await db
        .prepare(
          `SELECT person_id FROM identity_clusters WHERE parent_id IN (${placeholders})`,
        )
        .bind(...chunk)
        .all<{ person_id: string }>();

      for (const row of rows.results ?? []) {
        if (personIds.has(row.person_id)) continue;
        personIds.add(row.person_id);
        next.push(row.person_id);
      }
    }

    frontier = next;
  }

  const users: UserRow[] = [];
  for (const chunk of chunkArray([...personIds], IN_CHUNK_SIZE)) {
    const placeholders = chunk.map(() => '?').join(', ');
    const rows = await db
      .prepare(`SELECT * FROM users WHERE person_id IN (${placeholders})`)
      .bind(...chunk)
      .all<UserRow>();
    users.push(...(rows.results ?? []));
  }

  return { root, users };
}
