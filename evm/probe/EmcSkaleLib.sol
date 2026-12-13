// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ParamSet} from "src/IMLDSAVerifier.sol";
import {MLDSA} from "src/MLDSA.sol";

/**
 * EVM ML-DSA conformance 01: library-entry probe. RESEARCH HARNESS ONLY: not a verifier, not an adapter, not for
 * deployment. It calls the pinned SKALE library's own functions, unchanged, for what the vendor's deployed contracts do
 * not expose: the full computation with a context string (MLDSAVerifier takes the empty context only), verification
 * against key data the caller supplies (the vendor's verifier only reads data its factory wrote), and the
 * precomputation itself. Gas covers the library call and the copy of its arguments into memory.
 */
contract EmcSkaleLib {
    function full(uint8 set, bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool ok, uint256 gasUsed)
    {
        uint256 g0 = gasleft();
        ok = MLDSA.verifyWithContext(ParamSet.wrap(set), pk, ctx, m, sig);
        gasUsed = g0 - gasleft();
    }

    function pre(uint8 set, bytes calldata blob, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool ok, uint256 gasUsed)
    {
        uint256 g0 = gasleft();
        ok = MLDSA.verifyPrecomputedWithContext(ParamSet.wrap(set), blob, ctx, m, sig);
        gasUsed = g0 - gasleft();
    }

    function precompute(uint8 set, bytes calldata pk) external pure returns (bytes memory) {
        return MLDSA.precompute(ParamSet.wrap(set), pk);
    }
}
