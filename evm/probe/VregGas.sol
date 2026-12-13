// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * Verifier regression: gas-stipend probe. RESEARCH HARNESS ONLY: not a verifier, not an adapter, not for deployment.
 * Calls a verifier with STATICCALL and exactly `stipend` gas (the caller must hold at least 64/63 of it), and reports
 * (success, raw return data, gas). Used to sweep the gas a verification is given and to check that no stipend turns
 * into a wrong answer.
 */
contract VregGas {
    function call(address to, bytes calldata data, uint256 stipend) external view returns (bool success, bytes memory ret, uint256 gasUsed) {
        bytes memory d = data;
        require(gasleft() > stipend + stipend / 63 + 10_000, "VregGas: not enough gas for the stipend");
        uint256 g0 = gasleft();
        (success, ret) = to.staticcall{gas: stipend}(d);
        gasUsed = g0 - gasleft();
    }
}
