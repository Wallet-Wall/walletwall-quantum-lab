// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LMSVerifier3} from "pq-iot-auth/onchain/LMSVerifier3.sol";

/// Stateful hash feasibility 01, research harness only. The published LMS verification function (RFC 8554
/// Algorithm 6a; Siemingfong/pq-iot-auth, MIT) called on a whole message instead of the 32-byte value its published
/// entry point takes. The published source is inherited unchanged; the compiler generates different code for it in
/// this contract than in the published one, so what is measured here is this build's cost, and the harness reports
/// the difference. Nothing here is a verifier anyone should deploy: the inherited code is stated by its authors to be
/// research code that is not audited, and this contract adds no check of its own.
contract LmsProbe is LMSVerifier3 {
    function verify(bytes calldata pk, bytes calldata sig, bytes calldata message)
        external
        view
        returns (bool ok, uint256 gasUsed)
    {
        bytes memory m = message;
        uint256 g0 = gasleft();
        ok = _lms(pk, sig, m);
        gasUsed = g0 - gasleft();
    }
}

/// Research harness only: one static call with a gas limit of the caller's choosing, returning everything the call
/// gave back, so that a rejection with a stated reason can be told from a call that ended without one.
contract LmsCaller {
    function callWith(address target, bytes calldata input, uint256 gasLimit)
        external
        view
        returns (bool ok, bytes memory ret, uint256 gasUsed)
    {
        bytes memory buf = input;
        uint256 g0 = gasleft();
        (ok, ret) = target.staticcall{gas: gasLimit}(buf);
        gasUsed = g0 - gasleft();
    }

    /// The authors' own Meter contract read twice inside one call: the first reading meets the verifier's account
    /// cold and the second meets it warm (EIP-2929), with nothing else changed between them.
    function meterTwice(address meterContract, address target, bytes calldata input)
        external
        returns (uint256 first, uint256 second)
    {
        bytes memory data = abi.encodeWithSignature("meter(address,bytes)", target, input);
        (bool a, bytes memory r1) = meterContract.call(data);
        (bool b, bytes memory r2) = meterContract.call(data);
        require(a && b, "meter");
        (first,) = abi.decode(r1, (uint256, bool));
        (second,) = abi.decode(r2, (uint256, bool));
    }
}
