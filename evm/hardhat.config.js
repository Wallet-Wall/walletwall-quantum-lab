// The harness's only Hardhat configuration: one simulated EVM (EDR) under the rules in force on Ethereum mainnet at the
// time of measurement (Osaka: EIP-7825 per-transaction gas cap; EIP-170 and EIP-3860 size limits), a 60,000,000 block
// gas limit (the mainnet value read on 2026-12-06) and a zero base fee. Hardhat compiles nothing here: the harness
// compiles every contract itself with verified solc binaries (src/compile.mjs).
import { defineConfig } from 'hardhat/config';

export default defineConfig({
  networks: {
    edr: {
      type: 'edr-simulated',
      chainType: 'l1',
      hardfork: 'osaka',
      blockGasLimit: 60_000_000,
      allowUnlimitedContractSize: false,
      initialBaseFeePerGas: 0,
      // a failing transaction is mined with status 0 and measured, not turned into a client-side exception
      throwOnTransactionFailures: false,
    },
    // Diverse authorization 01 only (src/slh.mjs): the same simulated EVM under the rules before the per-transaction
    // gas cap (Prague), with a block gas limit large enough to complete a verification the cap forbids. It measures
    // what such a verification would cost; nothing run on it is a transaction Ethereum accepts today.
    edrUncapped: {
      type: 'edr-simulated',
      chainType: 'l1',
      hardfork: 'prague',
      blockGasLimit: 120_000_000,
      allowUnlimitedContractSize: false,
      initialBaseFeePerGas: 0,
      throwOnTransactionFailures: false,
    },
    // Hash-based feasibility 01 only (src/hbf.mjs): the uncapped network again, without the contract size limits of
    // EIP-170 and EIP-3860. It prices code that the limits in force refuse to deploy; nothing run on it is a contract
    // Ethereum accepts today.
    edrUnlimitedCode: {
      type: 'edr-simulated',
      chainType: 'l1',
      hardfork: 'prague',
      blockGasLimit: 120_000_000,
      allowUnlimitedContractSize: true,
      initialBaseFeePerGas: 0,
      throwOnTransactionFailures: false,
    },
  },
});
