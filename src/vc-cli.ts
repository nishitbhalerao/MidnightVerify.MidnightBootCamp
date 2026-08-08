/**
 * Interactive CLI for the MidnightVerify (verifiable credentials) contract.
 *
 * One wallet plays every role: authority, issuer, holder, and verifier. The
 * holder-side private state (.midnight-holder-state.json) stores the attributes
 * and opening used at issuance so the same wallet can later prove them in ZK.
 *
 * Run: npm run cli:vc   (after npm run deploy:vc)
 */
import * as readline from 'node:readline/promises';
import { WebSocket } from 'ws';

import { findDeployedContract } from '@midnight-ntwrk/midnight-js-contracts';

import { resolveNetwork, getOrCreateSeed, getDeployment } from './network';
import { createWallet, persistWalletState, unshieldedToken } from './wallet';
import {
  CATEGORIES,
  PRIVATE_STATE_ID,
  TITLES,
  SPECIALIZATIONS,
  SKILLS,
  buildWitnesses,
  coinPublicKeyBytes,
  createProviders,
  defaultSession,
  fromHex,
  keyHashOf,
  loadCompiledContract,
  loadHolderState,
  randomBytes32,
  removeHolderCredential,
  saveHolderCredential,
  toHex,
  type CredentialSession,
  type StoredCredential,
} from './vc-common';

// @ts-expect-error Required for wallet sync
globalThis.WebSocket = WebSocket;

const { network, config: networkConfig } = resolveNetwork();
const SEED = getOrCreateSeed(network);

function bigintPrompt(value: string, fallback: bigint): bigint {
  const trimmed = value.trim();
  if (trimmed === '') return fallback;
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n < 0) throw new Error(`Invalid non-negative number: ${trimmed}`);
  return BigInt(n);
}

function label(map: Record<number, string>, code: number): string {
  return map[code] !== undefined ? `${code} (${map[code]})` : `${code}`;
}

async function main() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

  try {
    console.log('\n╔══════════════════════════════════════════════════════════════╗');
    console.log('║  MidnightVerify — Verifiable Credentials CLI                 ║');
    console.log('╚══════════════════════════════════════════════════════════════╝\n');

    const deployment = getDeployment(network);
    if (!deployment) {
      console.error(`❌ No deployment found for network "${network}". Run: npm run deploy:vc\n`);
      process.exit(1);
    }

    console.log(`  Network: ${network}`);
    console.log(`  Contract: ${deployment.address}\n`);

    console.log('  Building wallet...');
    const walletCtx = await createWallet({ network, networkConfig, seed: SEED });
    const restoredCount = Object.values(walletCtx.restored).filter(Boolean).length;
    if (restoredCount > 0) {
      console.log(`  Restored ${restoredCount}/3 child wallets from .midnight-wallet-state — sync will resume from saved point.`);
    }

    console.log('  Syncing with network...');
    console.log('  ℹ  This may take several minutes depending on network size.\n');
    const syncStart = Date.now();
    const syncInterval = setInterval(() => {
      const elapsed = Math.round((Date.now() - syncStart) / 1000);
      process.stdout.write(`\r  ⏳ Still syncing... (${elapsed}s elapsed)   `);
    }, 5000);
    await walletCtx.wallet.waitForSyncedState();
    clearInterval(syncInterval);
    process.stdout.write('\r  ✓ Synced with network.                                      \n');

    const coinKey = coinPublicKeyBytes(walletCtx);
    const walletKeyHash = keyHashOf(coinKey);
    const walletKeyHashHex = toHex(walletKeyHash);

    const session: CredentialSession = defaultSession();

    console.log('  Connecting to contract...');
    const { zkConfigPath, compiledContract, ledger: Ledger } = await loadCompiledContract();
    const providers = await createProviders(walletCtx, networkConfig, zkConfigPath);

    const deployed: any = await findDeployedContract(providers, {
      compiledContract: compiledContract as any,
      contractAddress: deployment.address,
      privateStateId: PRIVATE_STATE_ID,
      initialPrivateState: buildWitnesses(coinKey, session),
    });

    console.log('  ✅ Connected!\n');
    console.log(`  Your wallet key hash: ${walletKeyHashHex}`);
    console.log('  (This wallet is the authority, so it governs the issuer registry.)\n');

    const readLedger = async () => {
      const contractState = await providers.publicDataProvider.queryContractState(deployment.address);
      if (!contractState) return null;
      return Ledger(contractState.data);
    };

    const listIssuers = async () => {
      const ledgerState = await readLedger();
      if (!ledgerState) {
        console.log('  No contract state found.\n');
        return;
      }
      const entries = [...ledgerState.issuers];
      console.log(`\n  Authorized issuers (${entries.length}):`);
      if (entries.length === 0) {
        console.log('    (none)');
      } else {
        for (const key of entries) {
          console.log(`    ${toHex(key)}${toHex(key) === walletKeyHashHex ? '  ← this wallet' : ''}`);
        }
      }
      console.log('');
    };

    const listCredentials = async () => {
      const ledgerState = await readLedger();
      if (!ledgerState) {
        console.log('  No contract state found.\n');
        return;
      }
      const entries = [...ledgerState.credentials];
      console.log(`\n  Credentials (${entries.length}):`);
      if (entries.length === 0) {
        console.log('    (none)');
      } else {
        for (const [id, record] of entries) {
          const category = Number(record.category);
          console.log(`    id:        ${toHex(id)}`);
          console.log(`      category: ${label(CATEGORIES, category)}`);
          console.log(`      holder:   ${toHex(record.holder)}${toHex(record.holder) === walletKeyHashHex ? '  ← this wallet' : ''}`);
          console.log(`      issuedAt: ${record.issuedAt.toString()}`);
          console.log(`      revoked:  ${record.revoked}`);
          console.log(`      commitment: ${toHex(record.commitment)}`);
          console.log('');
        }
      }
    };

    const listVerifications = async () => {
      const ledgerState = await readLedger();
      if (!ledgerState) {
        console.log('  No contract state found.\n');
        return;
      }
      const entries = [...ledgerState.verifications];
      console.log(`\n  Verification records (${entries.length}):`);
      if (entries.length === 0) {
        console.log('    (none)');
      } else {
        for (const [id, record] of entries) {
          console.log(`    id: ${toHex(id)}`);
          console.log(`      credentialId: ${toHex(record.credentialId)}`);
          console.log(`      verifier:     ${toHex(record.verifier)}`);
          console.log(`      conditions:   title≥${record.requestedTitle.toString()}, spec=${record.requestedSpecialization.toString()}, gpa*10≥${record.minGpaScaled.toString()}, skill=${record.minSkill.toString()}`);
          console.log(`      result:       ${record.result}`);
          console.log(`      verifiedAt:   ${record.verifiedAt.toString()}`);
          console.log('');
        }
      }
    };

    const walletBalance = async () => {
      const currentState = await walletCtx.wallet.waitForSyncedState();
      const tNight = currentState.unshielded.balances[unshieldedToken().raw] ?? 0n;
      const dust = currentState.dust.balance(new Date());
      console.log(`\n  tNight: ${tNight.toLocaleString()}`);
      console.log(`  DUST:   ${dust.toLocaleString()}\n`);
    };

    let running = true;
    while (running) {
      console.log('─── Menu ───────────────────────────────────────────────────────');
      console.log('  Issuer registry (authority):');
      console.log('    1. Register an issuer');
      console.log('    2. Remove an issuer');
      console.log('  Credentials (issuer):');
      console.log('    3. Issue a credential');
      console.log('    4. Revoke a credential');
      console.log('  Zero-knowledge proof (holder):');
      console.log('    5. Prove a credential');
      console.log('  Read-only:');
      console.log('    6. List issuers');
      console.log('    7. List credentials');
      console.log('    8. List verification records');
      console.log('    9. Check wallet balance');
      console.log('    0. Exit\n');

      const choice = await rl.question('  Your choice: ');

      try {
        switch (choice.trim()) {
          case '1': {
            console.log('\n  Register an issuer (only the authority can do this).');
            const issuerHex = await rl.question(`  Issuer key hash [default: this wallet = ${walletKeyHashHex}]: `);
            const issuerKey = fromHex(issuerHex.trim() || walletKeyHashHex);
            if (issuerKey.length !== 32) throw new Error('Key hash must be 32 bytes (64 hex chars)');
            console.log('\n  Submitting transaction (this may take 30-60 seconds)...');
            const tx = await deployed.callTx.registerIssuer(issuerKey);
            console.log(`\n  ✅ Issuer registered: ${toHex(issuerKey)}`);
            console.log(`  Transaction ID: ${tx.public.txId}`);
            console.log(`  Block height: ${tx.public.blockHeight}\n`);
            break;
          }

          case '2': {
            console.log('\n  Remove an issuer (only the authority can do this).');
            const issuerHex = await rl.question(`  Issuer key hash [default: this wallet = ${walletKeyHashHex}]: `);
            const issuerKey = fromHex(issuerHex.trim() || walletKeyHashHex);
            if (issuerKey.length !== 32) throw new Error('Key hash must be 32 bytes (64 hex chars)');
            console.log('\n  Submitting transaction (this may take 30-60 seconds)...');
            const tx = await deployed.callTx.removeIssuer(issuerKey);
            console.log(`\n  ✅ Issuer removed: ${toHex(issuerKey)}`);
            console.log(`  Transaction ID: ${tx.public.txId}`);
            console.log(`  Block height: ${tx.public.blockHeight}\n`);
            break;
          }

          case '3': {
            console.log('\n  Issue a credential (only an authorized issuer can do this).');
            const id = randomBytes32();
            const idHex = toHex(id);
            console.log(`  Generated credential id: ${idHex}`);
            const category = bigintPrompt(
              await rl.question(`  Category ${label(CATEGORIES, 0)}, 1, 2, or 3 [default: 0]: `),
              0n,
            );
            const title = bigintPrompt(
              await rl.question(`  Title ${label(TITLES, 0)}, 1, 2, 3, or 4 [default: 0]: `),
              0n,
            );
            const specialization = bigintPrompt(
              await rl.question(`  Specialization ${label(SPECIALIZATIONS, 0)}, 1-4 [default: 0]: `),
              0n,
            );
            const gpaScaled = bigintPrompt(
              await rl.question('  GPA × 10 (e.g. 75 for 7.5) [default: 0]: '),
              0n,
            );
            const skills: bigint[] = [];
            for (let i = 0; i < 4; i++) {
              const skill = bigintPrompt(
                await rl.question(`  Skill ${i + 1} ${label(SKILLS, 0)}, 1-4 [default: 0]: `),
                0n,
              );
              if (skill > 65535n) throw new Error('Skill code out of range');
              skills.push(skill);
            }
            const issuedAt = bigintPrompt(
              await rl.question(`  issuedAt unix seconds [default: ${Math.floor(Date.now() / 1000)}]: `),
              BigInt(Math.floor(Date.now() / 1000)),
            );
            const opening = randomBytes32();

            if (category > 65535n || title > 65535n || specialization > 65535n || gpaScaled > 65535n) {
              throw new Error('Codes must fit in 16 bits');
            }

            console.log('\n  Submitting transaction (this may take 30-60 seconds)...');
            const tx = await deployed.callTx.issueCredential(id, category, issuedAt);

            const stored: StoredCredential = {
              category: Number(category),
              issuedAt: issuedAt.toString(),
              attributes: {
                title: Number(title),
                specialization: Number(specialization),
                gpaScaled: Number(gpaScaled),
                skills: skills.map(Number),
              },
              openingHex: toHex(opening),
            };
            saveHolderCredential(idHex, stored);

            console.log(`\n  ✅ Credential issued: ${idHex}`);
            console.log(`  Transaction ID: ${tx.public.txId}`);
            console.log(`  Block height: ${tx.public.blockHeight}`);
            console.log('  📦 Private attributes + opening saved to .midnight-holder-state.json');
            console.log('     (never sent to the blockchain — only the commitment was published)\n');
            break;
          }

          case '4': {
            console.log('\n  Revoke a credential (only the issuing institution can do this).');
            const idHex = (await rl.question('  Credential id (hex): ')).trim();
            if (!idHex) throw new Error('Credential id required');
            const id = fromHex(idHex);
            if (id.length !== 32) throw new Error('Credential id must be 32 bytes (64 hex chars)');
            console.log('\n  Submitting transaction (this may take 30-60 seconds)...');
            const tx = await deployed.callTx.revokeCredential(id);
            console.log(`\n  ✅ Credential revoked: ${idHex}`);
            console.log(`  Transaction ID: ${tx.public.txId}`);
            console.log(`  Block height: ${tx.public.blockHeight}\n`);
            removeHolderCredential(idHex);
            break;
          }

          case '5': {
            console.log('\n  Prove a credential in zero knowledge (holder).');
            const holderState = loadHolderState();
            const ids = Object.keys(holderState.credentials);
            if (ids.length > 0) {
              console.log('  Credentials you hold:');
              for (let i = 0; i < ids.length; i++) {
                const c = holderState.credentials[ids[i]];
                const attr = c.attributes;
                console.log(`    [${i + 1}] ${ids[i]}  (title=${attr.title}, spec=${attr.specialization}, gpa*10=${attr.gpaScaled}, skills=[${attr.skills.join(',')}])`);
              }
            } else {
              console.log('  (no credentials in .midnight-holder-state.json — issue one first, option 3)');
            }
            const chosen = (await rl.question('  Credential id (hex) or [n]: ')).trim();
            let idHex: string;
            if (/^\d+$/.test(chosen)) {
              const idx = Number(chosen) - 1;
              if (idx < 0 || idx >= ids.length) throw new Error('Invalid selection');
              idHex = ids[idx];
            } else if (chosen === '') {
              throw new Error('Credential id required');
            } else {
              idHex = chosen;
            }
            const stored = holderState.credentials[idHex];
            if (!stored) {
              throw new Error(`No private attributes for ${idHex}. Only a holder who issued (or holds) it can prove it.`);
            }

            const verificationId = randomBytes32();
            console.log(`  Generated verification id: ${toHex(verificationId)}`);
            const verifierHex = await rl.question(`  Verifier key hash [default: ${walletKeyHashHex}]: `);
            const verifier = fromHex(verifierHex.trim() || walletKeyHashHex);
            if (verifier.length !== 32) throw new Error('Verifier key hash must be 32 bytes (64 hex chars)');
            const requestedTitle = bigintPrompt(
              await rl.question(`  Minimum title required ${label(TITLES, 0)}, 1-4 [default: 0 = none]: `),
              0n,
            );
            const requestedSpecialization = bigintPrompt(
              await rl.question(`  Exact specialization required ${label(SPECIALIZATIONS, 0)}, 1-4 [default: 0 = none]: `),
              0n,
            );
            const minGpaScaled = bigintPrompt(
              await rl.question('  Minimum GPA × 10 required [default: 0 = none]: '),
              0n,
            );
            const minSkill = bigintPrompt(
              await rl.question(`  Required skill ${label(SKILLS, 0)}, 1-4 [default: 0 = none]: `),
              0n,
            );
            const verifiedAt = bigintPrompt(
              await rl.question(`  verifiedAt unix seconds [default: ${Math.floor(Date.now() / 1000)}]: `),
              BigInt(Math.floor(Date.now() / 1000)),
            );

            if (
              requestedTitle > 65535n || requestedSpecialization > 65535n ||
              minGpaScaled > 65535n || minSkill > 65535n
            ) {
              throw new Error('Codes must fit in 16 bits');
            }

            session.attributes = {
              title: BigInt(stored.attributes.title),
              specialization: BigInt(stored.attributes.specialization),
              gpaScaled: BigInt(stored.attributes.gpaScaled),
              skills: stored.attributes.skills.map(BigInt),
            };
            session.opening = fromHex(stored.openingHex);

            console.log('\n  Submitting zero-knowledge proof transaction (this may take 30-60 seconds)...');
            const tx = await deployed.callTx.verifyCredential(
              fromHex(idHex),
              verificationId,
              verifier,
              requestedTitle,
              requestedSpecialization,
              minGpaScaled,
              minSkill,
              verifiedAt,
            );
            const result: boolean = tx.private.result;
            console.log(`\n  ${result ? '✅' : '❌'} Verification result: ${result}`);
            console.log(`  Transaction ID: ${tx.public.txId}`);
            console.log(`  Block height: ${tx.public.blockHeight}`);
            console.log('  (On the ledger, only the conditions and the boolean result');
            console.log('   were published — your title/specialization/GPA/skills stay private)\n');
            break;
          }

          case '6':
            await listIssuers();
            break;

          case '7':
            await listCredentials();
            break;

          case '8':
            await listVerifications();
            break;

          case '9':
            await walletBalance();
            break;

          case '0':
            running = false;
            console.log('\n  👋 Goodbye!\n');
            break;

          default:
            console.log('\n  ❌ Invalid choice. Please enter 0-9.\n');
        }
      } catch (error) {
        console.error('\n  ❌ Failed:', error instanceof Error ? error.message : error, '\n');
      }
    }

    await persistWalletState(network, walletCtx);
    await walletCtx.wallet.stop();
  } catch (error) {
    console.error('\n❌ Error:', error instanceof Error ? error.message : error);
  } finally {
    rl.close();
  }
}

main();
