// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Sha2Ext} from "sha512-nitro/src/Sha2Ext.sol";

/// Hash-based feasibility 01, research harness only: the SHA-512 of base/nitro-validator (MIT, unmodified) behind the
/// one entry point every measured implementation gets.
contract Sha512Nitro {
    function digest(bytes calldata data) external view returns (bytes memory out, uint256 gasUsed) {
        bytes memory m = data;
        uint256 g0 = gasleft();
        out = Sha2Ext.sha512(m, 0, m.length);
        gasUsed = g0 - gasleft();
    }
}
