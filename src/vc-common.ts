/**
 * Shared helpers for the verifiable-credentials (MidnightVerify) app.
 *
 * Builds on the scaffold patterns from network.ts / wallet.ts / deploy.ts.
 * Everything in this module is contract-agnostic glue: provider construction,
 * witness construction, hashing helpers, and holder-side private state IO.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { WebSocket } from 'ws';

import { CompiledContract } from '@midnight-ntwrk/midnight-js-protocol/compact-js';
import { levelPrivateStateProvider } from '@midnight-ntwrk/midnight-js-level-private-state-provider';
import { indexerPublicDataProvider } from '@midnight-ntwrk/midnight-js-indexer-public-data-provider';
import { NodeZkConfigProvider } from '@midnight-ntwrk/midnight-js-node-zk-config-provider';
import { httpClientProofProvider } from '@midnight-ntwrk/midnight-js-http-client-proof-provider';
import { Bytes32Descriptor, persistentHash } from '@midnight-ntwrk/compact-runtime';
import { encodeCoinPublicKey } from '@midnight-ntwrk/midnight-js-protocol/ledger';

import type { NetworkConfig } from './network';
import type { WalletContext } from './wallet';

// @ts-expect-error Required for wallet sync
globalThis.WebSocket = WebSocket;

// ─── Contract identity ────────────────────────────────────────────────────────

export const CONTRACT_NAME = 'midnight-verify';
export const PRIVATE_STATE_ID = 'midnightVerifyPrivateState';
export const PRIVATE_STATE_STORE = 'midnight-verify-state';
export const HOLDER_STATE_FILE = '.midnight-holder-state.json';

// Human-readable labels for the on-chain codes.
export const CATEGORIES: Record<number, string> = {
  0: 'education',
  1: 'certification',
  2: 'skill',
  3: 'experience',
};

export const TITLES: Record<number, string> = {
  0: 'none',
  1: 'diploma',
  2: 'bachelor',
  3: 'master',
  4: 'phd',
};

export const SPECIALIZATIONS: Record<number, string> = {
  0: 'none',
  1: 'blockchain',
  2: 'ai',
  3: 'cloud',
  4: 'finance',
};

export const SKILLS: Record<number, string> = {
  0: 'none',
  1: 'solidity',
  2: 'rust',
  3: 'typescript',
  4: 'zk',
};

// ─── Hash / byte helpers ──────────────────────────────────────────────────────

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

export function fromHex(hex: string): Uint8Array {
  return Buffer.from(hex, 'hex');
}

export function randomBytes32(): Uint8Array {
  return crypto.randomBytes(32);
}

// persistentHash<Bytes<32>>(x) == sha256(x). Matches the in-circuit computation
// used by the contract (verified against @midnight-ntwrk/compact-runtime).
export function keyHashOf(coinPublicKeyBytes: Uint8Array): Uint8Array {
  return persistentHash(Bytes32Descriptor, coinPublicKeyBytes);
}

// The wallet's coin public key as raw 32 bytes (the ledger represents it as a
// hex string; encodeCoinPublicKey normalizes it). Witnesses must return these
// raw bytes: the contract hashes them in-circuit via persistentHash, while the
// driver-side key hash (authorityKey / registered-issuer value) is keyHashOf.
export function coinPublicKeyBytes(walletCtx: WalletContext): Uint8Array {
  return encodeCoinPublicKey(walletCtx.shieldedSecretKeys.coinPublicKey);
}

// ─── Private (holder-side) state ──────────────────────────────────────────────

// JSON-safe holder-side credential record. Attributes are plain numbers on
// disk; convert to BigInt when feeding the circuit witnesses.
export interface StoredAttributes {
  title: number;
  specialization: number;
  gpaScaled: number;
  skills: number[];
}

export interface StoredCredential {
  category: number;
  issuedAt: string;
  attributes: StoredAttributes;
  openingHex: string;
}

interface HolderStateFile {
  version: 1;
  credentials: Record<string, StoredCredential>;
}

function holderStatePath(): string {
  return path.join(process.cwd(), HOLDER_STATE_FILE);
}

export function loadHolderState(): HolderStateFile {
  const p = holderStatePath();
  if (!fs.existsSync(p)) return { version: 1, credentials: {} };
  try {
    const parsed = JSON.parse(fs.readFileSync(p, 'utf-8')) as HolderStateFile;
    if (parsed.version !== 1) throw new Error('unsupported holder-state version');
    return parsed;
  } catch (e) {
    throw new Error(`Failed to parse ${p}: ${(e as Error).message}`);
  }
}

export function saveHolderCredential(idHex: string, record: StoredCredential): void {
  const state = loadHolderState();
  state.credentials[idHex] = record;
  const tmp = `${holderStatePath()}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`);
  fs.renameSync(tmp, holderStatePath());
}

export function removeHolderCredential(idHex: string): void {
  const state = loadHolderState();
  delete state.credentials[idHex];
  const tmp = `${holderStatePath()}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`);
  fs.renameSync(tmp, holderStatePath());
}

// ─── Witnesses ────────────────────────────────────────────────────────────────

export interface CredentialSession {
  attributes: {
    title: bigint;
    specialization: bigint;
    gpaScaled: bigint;
    skills: bigint[];
  };
  opening: Uint8Array;
}

export function defaultSession(): CredentialSession {
  return {
    attributes: { title: 0n, specialization: 0n, gpaScaled: 0n, skills: [0n, 0n, 0n, 0n] },
    opening: new Uint8Array(32),
  };
}

// The single demo wallet is authority, issuer, holder, and verifier all at
// once. Key witnesses return the raw coin public key bytes — the contract
// applies persistentHash in-circuit to bind keys. The `session` object is
// captured by reference: mutating it before a callTx changes what the
// attributes()/opening() witnesses reveal for that transaction.
export function buildWitnesses(coinPublicKey: Uint8Array, session: CredentialSession): any {
  return {
    issuerKey: (context: any) => [context, coinPublicKey],
    holderKey: (context: any) => [context, coinPublicKey],
    attributes: (context: any) => [context, session.attributes],
    opening: (context: any) => [context, session.opening],
  };
}

// ─── Compiled contract loading ────────────────────────────────────────────────

export async function loadCompiledContract(): Promise<{
  zkConfigPath: string;
  compiledContract: any;
  contract: any;
  ledger: any;
}> {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const zkConfigPath = path.resolve(__dirname, '..', 'contracts', 'managed', CONTRACT_NAME);
  const contractPath = path.join(zkConfigPath, 'contract', 'index.js');
  if (!fs.existsSync(contractPath)) {
    throw new Error('Contract not compiled! Run: npm run compile:vc');
  }
  const module = await import(pathToFileURL(contractPath).href);
  const compiledContract = CompiledContract.make(CONTRACT_NAME, module.Contract).pipe(
    CompiledContract.withVacantWitnesses,
    CompiledContract.withCompiledFileAssets(zkConfigPath),
  );
  return { zkConfigPath, compiledContract, contract: module.Contract, ledger: module.ledger };
}

// ─── Providers ────────────────────────────────────────────────────────────────

export async function createProviders(walletCtx: WalletContext, networkConfig: NetworkConfig, zkConfigPath: string): Promise<any> {
  // The SDK requires the private-state password to be at least 16 characters.
  // The default below is a placeholder for local devnet only — set a strong
  // password via PRIVATE_STATE_PASSWORD when you move to a non-local target.
  const privateStatePassword = process.env.PRIVATE_STATE_PASSWORD?.trim() || 'Local-Devnet-Development-Placeholder-1';

  const walletProvider = {
    getCoinPublicKey: () => walletCtx.shieldedSecretKeys.coinPublicKey,
    getEncryptionPublicKey: () => walletCtx.shieldedSecretKeys.encryptionPublicKey,
    async balanceTx(tx: any, ttl?: Date) {
      const recipe = await walletCtx.wallet.balanceUnboundTransaction(
        tx,
        { shieldedSecretKeys: walletCtx.shieldedSecretKeys, dustSecretKey: walletCtx.dustSecretKey },
        { ttl: ttl ?? new Date(Date.now() + 30 * 60 * 1000) },
      );
      return walletCtx.wallet.finalizeRecipe(recipe);
    },
    submitTx: (tx: any) => walletCtx.wallet.submitTransaction(tx) as any,
  };

  const zkConfigProvider = new NodeZkConfigProvider(zkConfigPath);
  const accountId = walletCtx.unshieldedKeystore.getBech32Address().toString();

  return {
    privateStateProvider: levelPrivateStateProvider({
      privateStateStoreName: PRIVATE_STATE_STORE,
      accountId,
      privateStoragePasswordProvider: () => privateStatePassword,
    }),
    publicDataProvider: indexerPublicDataProvider(networkConfig.indexer, networkConfig.indexerWS),
    zkConfigProvider,
    proofProvider: httpClientProofProvider(networkConfig.proofServer, zkConfigProvider),
    walletProvider,
    midnightProvider: walletProvider,
  };
}
