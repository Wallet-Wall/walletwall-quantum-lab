// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * EVM ML-DSA conformance 01: forwarding probe. RESEARCH HARNESS ONLY: not a verifier, not an adapter, not for deployment.
 * Forwards exact calldata to a verifier with STATICCALL and reports (success, raw return data, gas). The gas is the
 * callee's consumption plus the STATICCALL itself; the call data is in memory before the measurement starts.
 */
contract EmcForward {
    function fwd(address to, bytes calldata data) external view returns (bool success, bytes memory ret, uint256 gasUsed) {
        bytes memory d = data;
        uint256 g0 = gasleft();
        (success, ret) = to.staticcall(d);
        gasUsed = g0 - gasleft();
    }
}
