// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SLHDSA} from "slhdsa-solidity/SLHDSA.sol";

/**
 * SLH-DSA measurement harness of diverse authorization 01. RESEARCH HARNESS ONLY: not a verifier, not an adapter,
 * not for deployment. The cryptography is the pinned upstream library (skalenetwork/slhdsa-solidity, MIT), unmodified;
 * these two contracts only make its functions callable and measurable on the local simulated EVM.
 *
 * SlhTarget exposes the library's two entry points with calldata arguments, as a contract that wanted a context
 * string would (the upstream deployable contract verifies with an empty context only).
 * SlhMeter forwards one call and reports (success, raw return data, gas): a gasleft() delta that covers the callee's
 * consumption, the STATICCALL opcode itself, and the copies the forwarding makes (the call data into memory before the
 * call, the return data after it). measureMany does the same for several calls in a row, so that two
 * verifications (one per signature scheme) can be paid for by one transaction. Neither interprets a verdict, and
 * neither is a signature combiner: no rule about which verdicts are required lives here.
 */
contract SlhTarget {
    /// @notice FIPS 205 Algorithm 24 (pure SLH-DSA with a context string), as the upstream library implements it.
    function verifyWithContext(
        uint256 set,
        bytes calldata pk,
        bytes calldata ctx,
        bytes calldata message,
        bytes calldata sig
    ) external view returns (bool) {
        return SLHDSA.verifyWithContext(set, pk, ctx, message, sig);
    }

    /// @notice FIPS 205 Algorithm 20 (slh_verify_internal), for the NIST internal-interface vectors.
    function verifyInternal(uint256 set, bytes calldata pk, bytes calldata mPrime, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SLHDSA.verifyInternal(set, pk, mPrime, sig);
    }
}

contract SlhMeter {
    /// @notice Forward `data` to `target` once and report (success, raw return data, gas).
    function measure(address target, bytes calldata data)
        external
        view
        returns (bool success, bytes memory ret, uint256 gasUsed)
    {
        uint256 g0 = gasleft();
        (success, ret) = target.staticcall(data);
        gasUsed = g0 - gasleft();
    }

    /// @notice Forward `datas[i]` to `targets[i]`, in order, inside one call, and report each call's
    ///         (success, first word of the return data, length of the return data, gas). Nothing is combined: the
    ///         caller reads two results, and can tell an empty or odd-sized return from a verdict.
    function measureMany(address[] calldata targets, bytes[] calldata datas)
        external
        view
        returns (bool[] memory success, bytes32[] memory head, uint256[] memory retBytes, uint256[] memory gasUsed)
    {
        uint256 n = targets.length;
        require(datas.length == n, "length");
        success = new bool[](n);
        head = new bytes32[](n);
        retBytes = new uint256[](n);
        gasUsed = new uint256[](n);
        for (uint256 i = 0; i < n; i++) {
            uint256 g0 = gasleft();
            (bool ok, bytes memory ret) = targets[i].staticcall(datas[i]);
            gasUsed[i] = g0 - gasleft();
            success[i] = ok;
            retBytes[i] = ret.length;
            if (ret.length >= 32) head[i] = bytes32(ret);
        }
    }
}
