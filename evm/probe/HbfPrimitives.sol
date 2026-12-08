// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SLHDSA} from "slhdsa-solidity/SLHDSA.sol";
import {SHA512} from "slhdsa-solidity/SHA512.sol";

/**
 * Hash-based feasibility 01: what the hash functions of the pinned SLH-DSA verifier cost, one call at a time.
 * RESEARCH HARNESS ONLY: not a verifier, not for deployment. The cryptography is the pinned upstream library
 * (skalenetwork/slhdsa-solidity, MIT), unmodified. This contract only makes the library's own F, H and T functions
 * (FIPS 205 section 11.2) and its SHA-512 callable in isolation, and reports a gasleft() delta around `reps` calls in
 * a row. The delta includes this contract's loop (a counter and a comparison per call), so a per-call figure taken
 * from two values of `reps` is the library function plus that loop step. Nothing here decides whether a signature is
 * valid.
 */
contract HbfPrimitives {
    function _ctx(uint256 set, bytes memory pk) private pure returns (SLHDSA.Ctx memory c, uint256 n) {
        (bool ok, SLHDSA.Params memory p) = SLHDSA.params(set);
        require(ok && pk.length == 2 * p.n, "set");
        c = SLHDSA.context(p, pk);
        n = p.n;
    }

    /// @notice `reps` applications of F, each on the previous output (a chain under one address).
    function f(uint256 set, bytes calldata pk, uint256 adrs, uint256 x, uint256 reps)
        external
        view
        returns (uint256 out, uint256 gasUsed)
    {
        (SLHDSA.Ctx memory c,) = _ctx(set, pk);
        uint256 g0 = gasleft();
        for (uint256 i = 0; i < reps; ++i) {
            x = SLHDSA.F(c, adrs, x);
        }
        gasUsed = g0 - gasleft();
        out = x;
    }

    /// @notice `reps` applications of H, each with the previous output as its left input.
    function h(uint256 set, bytes calldata pk, uint256 adrs, uint256 l, uint256 r, uint256 reps)
        external
        view
        returns (uint256 out, uint256 gasUsed)
    {
        (SLHDSA.Ctx memory c,) = _ctx(set, pk);
        uint256 g0 = gasleft();
        for (uint256 i = 0; i < reps; ++i) {
            l = SLHDSA.H(c, adrs, l, r);
        }
        gasUsed = g0 - gasleft();
        out = l;
    }

    /// @notice `reps` applications of T on the same `values` (a whole number of n-byte values).
    function t(uint256 set, bytes calldata pk, uint256 adrs, bytes calldata values, uint256 reps)
        external
        view
        returns (uint256 out, uint256 gasUsed)
    {
        (SLHDSA.Ctx memory c, uint256 n) = _ctx(set, pk);
        bytes memory v = values;
        uint256 cnt = v.length / n;
        require(cnt * n == v.length && cnt > 0, "values");
        uint256 src;
        assembly ("memory-safe") {
            src := add(v, 0x20)
        }
        uint256 g0 = gasleft();
        for (uint256 i = 0; i < reps; ++i) {
            out = SLHDSA.T(c, adrs, src, cnt);
        }
        gasUsed = g0 - gasleft();
    }

    /// @notice SHA-512 of `data` by the library's own wrapper, and the gas of that call.
    function digest(bytes calldata data) external view returns (bytes memory out, uint256 gasUsed) {
        bytes memory m = data;
        uint256 g0 = gasleft();
        out = SHA512.hash(m);
        gasUsed = g0 - gasleft();
    }
}
