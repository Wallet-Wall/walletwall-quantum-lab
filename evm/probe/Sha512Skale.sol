// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SHA512} from "slhdsa-solidity/SHA512.sol";

/// Hash-based feasibility 01, research harness only: the SHA-512 of the pinned SLH-DSA verifier
/// (skalenetwork/slhdsa-solidity, MIT, unmodified) behind the one entry point every measured implementation gets.
contract Sha512Skale {
    function digest(bytes calldata data) external view returns (bytes memory out, uint256 gasUsed) {
        bytes memory m = data;
        uint256 g0 = gasleft();
        out = SHA512.hash(m);
        gasUsed = g0 - gasleft();
    }
}
