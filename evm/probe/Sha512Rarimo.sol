// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SHA512} from "sha512-rarimo/contracts/utils/SHA512.sol";

/// Hash-based feasibility 01, research harness only: the SHA-512 of rarimo/passport-contracts (MIT, unmodified)
/// behind the one entry point every measured implementation gets.
contract Sha512Rarimo {
    function digest(bytes calldata data) external view returns (bytes memory out, uint256 gasUsed) {
        bytes memory m = data;
        uint256 g0 = gasleft();
        out = SHA512.sha512(m);
        gasUsed = g0 - gasleft();
    }
}
