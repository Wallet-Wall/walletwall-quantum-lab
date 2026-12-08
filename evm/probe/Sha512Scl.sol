// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SCL_sha512} from "sha512-scl/src/hash/SCL_sha512.sol";

/// Hash-based feasibility 01, research harness only: the SHA-512 of get-smooth/crypto-lib (MIT, unmodified) behind
/// the one entry point every measured implementation gets. The two halves are joined after the gas reading.
contract Sha512Scl {
    function digest(bytes calldata data) external view returns (bytes memory out, uint256 gasUsed) {
        bytes memory m = data;
        uint256 g0 = gasleft();
        (bytes32 high, bytes32 low) = SCL_sha512.sha512(m);
        gasUsed = g0 - gasleft();
        out = abi.encodePacked(high, low);
    }
}
