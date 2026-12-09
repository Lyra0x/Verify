import type { IdentityClusterRow, UserRow } from '../../types/domain';

/**
 * D1-backed Union-Find over `identity_clusters`.
 *
 * Each row is a node. The root of a set is the row where `parent_id` points to
 * its own `person_id`. All cluster-level properties (banned state / reason)
 * live on the root.
 */

const MAX_ROOT_HOPS = 32;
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

/**
 * Merge the clusters containing `personIdA` and `personIdB`.
 *
 * Canonical root selection prefers an already-banned root, then the
 * lexicographically smaller `person_id` for determinism. Rows referencing the
 * merged child via `users.person_id` / `device_tokens.person_id` are repointed
 * at the canonical `person_id`.
 */
export async function unionClusters(
  db: D1Database,
  personIdA: string,
  personIdB: string,
  banReason?: string,
  now: number = Date.now(),
): Promise<IdentityClusterRow> {
  const rootA = await ensureCluster(db, personIdA, now);
  const rootB = await ensureCluster(db, personIdB, now);

  const shouldBan =
    rootA.is_banned === 1 || rootB.is_banned === 1 || Boolean(banReason);
  const effectiveBanReason = shouldBan
    ? (banReason ?? rootA.ban_reason ?? rootB.ban_reason ?? null)
    : null;

  if (rootA.person_id === rootB.person_id) {
    if (banReason && (!rootA.is_banned || rootA.ban_reason !== banReason)) {
      await db
        .prepare(
          'UPDATE identity_clusters SET is_banned = 1, ban_reason = ?, updated_at = ? WHERE person_id = ?',
        )
        .bind(banReason, now, rootA.person_id)
        .run();
      return {
        ...rootA,
        is_banned: 1,
        ban_reason: banReason,
        updated_at: now,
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

  await db.batch([
    db
      .prepare(
        'UPDATE identity_clusters SET parent_id = ?, is_banned = ?, ban_reason = ?, updated_at = ? WHERE person_id = ?',
      )
      .bind(
        canonical.person_id,
        shouldBan ? 1 : 0,
        effectiveBanReason,
        now,
        merged.person_id,
      ),
    db
      .prepare(
        'UPDATE identity_clusters SET is_banned = ?, ban_reason = ?, updated_at = ? WHERE person_id = ?',
      )
      .bind(shouldBan ? 1 : 0, effectiveBanReason, now, canonical.person_id),
    db
      .prepare('UPDATE users SET person_id = ? WHERE person_id = ?')
      .bind(canonical.person_id, merged.person_id),
    db
      .prepare('UPDATE device_tokens SET person_id = ? WHERE person_id = ?')
      .bind(canonical.person_id, merged.person_id),
  ]);

  return {
    ...canonical,
    parent_id: canonical.person_id,
    is_banned: shouldBan ? 1 : 0,
    ban_reason: effectiveBanReason,
    updated_at: now,
  };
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
  const root = await findRoot(db, personId);
  if (!root) return;

  await db
    .prepare(
      'UPDATE identity_clusters SET is_banned = 0, ban_reason = NULL, updated_at = ? WHERE person_id = ?',
    )
    .bind(now, root.person_id)
    .run();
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
