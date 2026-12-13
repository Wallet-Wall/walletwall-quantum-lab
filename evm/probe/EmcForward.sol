// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * EVM ML-DSA conformance 01: forwarding probe. RESEARCH HARNESS ONLY: not a verifier, not an adapter, not for deployment.
 * Forwards exact calldata to a verifier with STATICCALL and reports (success, raw return data, gas). The gas is the
 * callee's consumption plus the STATICCALL itself; the call data is in memory before the measurement starts.
 * gasAvailable is gasleft() just before the call: the callee receives at most 63/64 of it (EIP-150).
 */
contract EmcForward {
    function fwd(address to, bytes calldata data) external view returns (bool success, bytes memory ret, uint256 gasUsed, uint256 gasAvailable) {
        bytes memory d = data;
        uint256 g0 = gasleft();
        gasAvailable = g0;
        (success, ret) = to.staticcall(d);
        gasUsed = g0 - gasleft();
    }
}
