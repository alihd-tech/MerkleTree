import { createHash } from 'node:crypto'

/**
 * Merkle tree over (wallet, allocation) pairs.
 *
 * The root is published when an epoch finalizes, *before* any claim opens.
 * That is what turns "we ran the formula" from a claim into something a holder
 * can check: recompute the leaves from the published epoch file, rebuild the
 * root, compare. If we quietly edited an allocation afterwards the root moves.
 *
 * Sorted-pair hashing means a proof carries no left/right flags, and the leaf
 * domain is prefixed so an internal node can never be replayed as a leaf.
 */

const LEAF_PREFIX = Buffer.from([0x00])
const NODE_PREFIX = Buffer.from([0x01])

const sha256 = (...parts: Buffer[]): Buffer =>
  createHash('sha256').update(Buffer.concat(parts)).digest()

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

/**
 * Base58 -> raw 32 bytes.
 *
 * Written out rather than pulled from `bs58`, which is only a transitive
 * dependency here, and to keep this module free of the wallet stack — the same
 * reason `solana.ts` speaks raw JSON-RPC.
 */
const decodeBase58 = (value: string): Buffer => {
  const bytes: number[] = [0]

  for (const char of value) {
    let carry = BASE58_ALPHABET.indexOf(char)
    if (carry < 0) throw new Error(`Not a base58 character: ${char}`)

    for (let i = 0; i < bytes.length; i += 1) {
      carry += bytes[i]! * 58
      bytes[i] = carry & 0xff
      carry >>= 8
    }

    while (carry > 0) {
      bytes.push(carry & 0xff)
      carry >>= 8
    }
  }

  // Each leading '1' is a leading zero byte, which the arithmetic above drops.
  for (const char of value) {
    if (char !== '1') break
    bytes.push(0)
  }

  const decoded = Buffer.from(bytes.reverse())

  if (decoded.length !== 32) {
    throw new Error(`Expected a 32-byte address, got ${decoded.length} from "${value}"`)
  }

  return decoded
}

const u64le = (value: bigint | number | string): Buffer => {
  const buffer = Buffer.alloc(8)
  buffer.writeBigUInt64LE(BigInt(value))
  return buffer
}

export interface MerkleEntry {
  wallet: string
  /**
   * Allocation in **base units** (integer string) — i.e. already multiplied by
   * 10^decimals. The on-chain program transfers exactly this number, so a value
   * in whole tokens here would under-pay every recipient by 10^decimals.
   */
  amount: string
}

/**
 * Leaf = sha256(0x00 ‖ epoch_id_le ‖ pubkey ‖ amount_le).
 *
 * Fixed-width raw bytes rather than a formatted string, because the on-chain
 * verifier has to reproduce this exactly and base58-encoding a pubkey inside a
 * program costs compute and code size for no benefit. It is also unambiguous:
 * a delimited string has to argue that no field can contain the delimiter,
 * whereas fixed-width fields cannot be made to overlap at all.
 *
 * Mirrors `verify_proof` / the leaf construction in
 * `programs/airdrop-distributor/src/lib.rs`. Change the two together or every
 * proof stops verifying.
 */
export const leafHash = (entry: MerkleEntry, epochId: number): Buffer =>
  sha256(LEAF_PREFIX, u64le(epochId), decodeBase58(entry.wallet), u64le(entry.amount))

const pairHash = (a: Buffer, b: Buffer): Buffer =>
  Buffer.compare(a, b) <= 0 ? sha256(NODE_PREFIX, a, b) : sha256(NODE_PREFIX, b, a)

export interface MerkleTree {
  root: string
  /** Every level, leaves first. */
  layers: Buffer[][]
  /** wallet -> leaf index. */
  index: Map<string, number>
}

export const buildMerkleTree = (entries: MerkleEntry[], epochId: number): MerkleTree | null => {
  if (entries.length === 0) return null

  // Sort by wallet so the tree is reproducible from the epoch file alone,
  // independent of the order the scorer happened to emit.
  const sorted = [...entries].sort((a, b) => (a.wallet < b.wallet ? -1 : a.wallet > b.wallet ? 1 : 0))

  const index = new Map<string, number>()
  sorted.forEach((entry, position) => index.set(entry.wallet, position))

  const layers: Buffer[][] = [sorted.map((entry) => leafHash(entry, epochId))]

  while (layers[layers.length - 1]!.length > 1) {
    const current = layers[layers.length - 1]!
    const next: Buffer[] = []

    for (let i = 0; i < current.length; i += 2) {
      const left = current[i]!
      const right = current[i + 1]
      // An odd node is promoted unchanged rather than paired with itself,
      // which avoids the duplicate-leaf forgery that self-pairing allows.
      next.push(right ? pairHash(left, right) : left)
    }

    layers.push(next)
  }

  return {
    root: layers[layers.length - 1]![0]!.toString('hex'),
    layers,
    index
  }
}

export const getProof = (tree: MerkleTree, wallet: string): string[] => {
  const position = tree.index.get(wallet)
  if (position == null) return []

  const proof: string[] = []
  let idx = position

  for (let level = 0; level < tree.layers.length - 1; level += 1) {
    const layer = tree.layers[level]!
    const isRight = idx % 2 === 1
    const siblingIdx = isRight ? idx - 1 : idx + 1
    const sibling = layer[siblingIdx]

    // No sibling means this node was promoted unchanged; nothing to prove at
    // this level.
    if (sibling) proof.push(sibling.toString('hex'))

    idx = Math.floor(idx / 2)
  }

  return proof
}

/** Client-side equivalent of the on-chain check. Also used by the tests. */
export const verifyProof = (
  entry: MerkleEntry,
  epochId: number,
  proof: string[],
  root: string
): boolean => {
  let computed = leafHash(entry, epochId)

  for (const step of proof) {
    computed = pairHash(computed, Buffer.from(step, 'hex'))
  }

  return computed.toString('hex') === root
}
