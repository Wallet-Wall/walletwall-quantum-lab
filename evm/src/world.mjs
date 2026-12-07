// One simulated EVM (Hardhat 3 EDR, Osaka rules, EIP-7825 enforced) and the raw operations the campaign needs:
// deployments from raw bytecode, transactions with receipts, eth_call and eth_estimateGas. No network of any kind.
import { network } from 'hardhat';
import { ethers } from 'ethers';
import { TX_GAS_CAP, byteLength, calldataGas, unhex, with0x } from './lib.mjs';

export async function createWorld(name = 'edr') {
  const conn = await network.create(name);
  const provider = conn.provider;
  const rpc = (method, params = []) => provider.request({ method, params });
  const [from] = await rpc('eth_accounts');
  const chainId = Number(await rpc('eth_chainId'));
  const clientVersion = await rpc('web3_clientVersion');

  async function sendTx({ to, data, gas = TX_GAS_CAP }) {
    const h = await rpc('eth_sendTransaction', [{ from, to, data, gas: '0x' + gas.toString(16) }]);
    const r = await rpc('eth_getTransactionReceipt', [h]);
    return { hash: h, status: r.status, gasUsed: Number(r.gasUsed), contractAddress: r.contractAddress, receipt: r };
  }

  /** Deploy initcode; returns address, gas used, runtime as deployed. Throws if the creation failed. */
  async function deploy(initcodeHex) {
    const r = await sendTx({ data: with0x(initcodeHex) });
    if (r.status !== '0x1') throw new Error(`deployment failed: ${JSON.stringify(r.receipt).slice(0, 300)}`);
    const code = await rpc('eth_getCode', [r.contractAddress, 'latest']);
    return { address: r.contractAddress, gasUsed: r.gasUsed, code, runtimeBytes: byteLength(code), initcodeBytes: byteLength(initcodeHex) };
  }

  /** initcode that returns `runtime` verbatim: PUSH2 len, DUP1, PUSH1 0x0c, PUSH1 0, CODECOPY, PUSH1 0, RETURN. */
  const rawInitcode = (runtimeHex) => {
    const rt = runtimeHex.replace(/^0x/, '');
    return '0x61' + (rt.length / 2).toString(16).padStart(4, '0') + '80600c6000396000f3' + rt;
  };

  async function call(to, data, gas = TX_GAS_CAP) {
    return rpc('eth_call', [{ from, to, data, gas: '0x' + gas.toString(16) }, 'latest']);
  }

  async function estimate(to, data) {
    try {
      return { ok: true, gas: Number(await rpc('eth_estimateGas', [{ from, to, data }])) };
    } catch (e) {
      return { ok: false, error: String(e.message ?? e).split('\n')[0].slice(0, 200) };
    }
  }

  /** A direct transaction: receipt gas and the calldata split (EIP-2028 standard part, EIP-7623 floor). */
  async function directTx(to, data, gas = TX_GAS_CAP) {
    const r = await sendTx({ to, data, gas });
    const cd = calldataGas(unhex(data));
    return { status: r.status, gasUsed: r.gasUsed, calldata: cd, executionGas: r.gasUsed - cd.standard, floorBinds: r.gasUsed === cd.floor };
  }

  return { provider, rpc, from, chainId, clientVersion, sendTx, deploy, rawInitcode, call, estimate, directTx, ethers };
}

export const iface = (abi) => new ethers.Interface(abi);
