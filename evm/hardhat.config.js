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
  },
});
