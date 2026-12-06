// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/**
 * Verifier-economics measurement probe. RESEARCH HARNESS ONLY: not a verifier, not an adapter, not for deployment.
 *
 * Every figure it returns is a gasleft() delta on the local simulated EVM. The verification probes forward the exact
 * calldata a caller would send and report (success, raw return data, gas): the callee's consumption plus the
 * STATICCALL opcode itself (account access and return-data copy). The storage probes measure the EVM cost of the
 * ways a public key can be kept on chain. Nothing here interprets a verdict.
 */
contract VeconProbe {
    bytes4 internal constant SEL_VERIFY_CTX = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));
    bytes4 internal constant SEL_VERIFY_32 = bytes4(keccak256("verify(bytes,bytes32,bytes)"));

    /// @notice Forward verify(pk, m, sig, ctx) once and report (success, raw return data, gas).
    function tryCtx(address verifier, bytes calldata pk, bytes calldata m, bytes calldata sig, bytes calldata ctx)
        external
        view
        returns (bool success, bytes memory ret, uint256 gasUsed)
    {
        bytes memory data = abi.encodeWithSelector(SEL_VERIFY_CTX, pk, m, sig, ctx);
        uint256 g0 = gasleft();
        (success, ret) = verifier.staticcall(data);
        gasUsed = g0 - gasleft();
    }

    /// @notice Forward verify(pk, digest, sig) once and report (success, raw return data, gas).
    function try32(address verifier, bytes calldata pk, bytes32 digest, bytes calldata sig)
        external
        view
        returns (bool success, bytes memory ret, uint256 gasUsed)
    {
        bytes memory data = abi.encodeWithSelector(SEL_VERIFY_32, pk, digest, sig);
        uint256 g0 = gasleft();
        (success, ret) = verifier.staticcall(data);
        gasUsed = g0 - gasleft();
    }

    /// @notice k verifications of verify(pk, m, sig, ctx) in one call. The call data of each is rebuilt at the SAME
    ///         memory offset, so the harness's memory cost does not grow with k. Reverts unless every verification
    ///         returns true: a verification starved of gas must fail the whole call, or eth_estimateGas would find a
    ///         gas limit at which the loop completes with fewer acceptances. Returns k and the gas of the loop.
    function tryCtxK(
        address verifier,
        bytes[] calldata pks,
        bytes[] calldata ms,
        bytes[] calldata sigs,
        bytes[] calldata ctxs
    ) external view returns (uint256 accepted, uint256 gasUsed) {
        require(pks.length == ms.length && pks.length == sigs.length && pks.length == ctxs.length, "length");
        uint256 g0 = gasleft();
        uint256 fmp;
        assembly {
            fmp := mload(0x40)
        }
        for (uint256 i = 0; i < pks.length; i++) {
            bytes memory data = abi.encodeWithSelector(SEL_VERIFY_CTX, pks[i], ms[i], sigs[i], ctxs[i]);
            (bool ok, bytes memory ret) = verifier.staticcall(data);
            require(ok && ret.length == 32 && abi.decode(ret, (bool)), "verification failed");
            accepted++;
            assembly {
                mstore(0x40, fmp)
            }
        }
        gasUsed = g0 - gasleft();
    }

    /// @notice One STATICCALL to the Keccak-f[1600] helper with a raw message (its batched SHAKE256 entry for every
    ///         length except 800 bytes): the on-chain cost of one SHAKE256 evaluation as the verifiers perform it.
    function shake(address helper, bytes calldata message)
        external
        view
        returns (bool success, bytes memory ret, uint256 gasUsed)
    {
        bytes memory data = message;
        uint256 g0 = gasleft();
        (success, ret) = helper.staticcall(data);
        gasUsed = g0 - gasleft();
    }

    // ------------------------------------------------------------------ key placement probes

    mapping(uint256 => uint256) internal words;
    mapping(bytes32 => bytes32) internal commitments;

    /// @notice Write `key` into fresh storage slots (one SSTORE per 32-byte word) under `salt`; returns the gas.
    function storeWords(uint256 salt, bytes calldata key) external returns (uint256 gasUsed) {
        uint256 g0 = gasleft();
        uint256 n = (key.length + 31) / 32;
        uint256 base = uint256(keccak256(abi.encode(salt))) & ~uint256(0xffff);
        for (uint256 i = 0; i < n; i++) {
            uint256 w;
            assembly {
                w := calldataload(add(key.offset, mul(i, 32)))
            }
            words[base + i] = w;
        }
        gasUsed = g0 - gasleft();
    }

    /// @notice Read `nWords` storage words written by storeWords(salt, ...) into memory (cold SLOADs); returns the gas.
    function readWords(uint256 salt, uint256 nWords) external returns (uint256 gasUsed, bytes32 digest) {
        uint256 g0 = gasleft();
        uint256 base = uint256(keccak256(abi.encode(salt))) & ~uint256(0xffff);
        bytes memory out = new bytes(nWords * 32);
        for (uint256 i = 0; i < nWords; i++) {
            uint256 w = words[base + i];
            assembly {
                mstore(add(add(out, 32), mul(i, 32)), w)
            }
        }
        digest = keccak256(out);
        gasUsed = g0 - gasleft();
    }

    /// @notice Deploy `key` as the runtime code of a fresh contract behind a 0x00 STOP byte with CREATE2(salt), using
    ///         the creation code of 0xsequence SSTORE2 (PUSH4 len, DUP1, PUSH1 0x0e, PUSH1 0, CODECOPY, PUSH1 0,
    ///         RETURN, then the runtime); returns the address and the gas of the creation.
    function deployCode(bytes32 salt, bytes calldata key) external returns (address at, uint256 gasUsed) {
        bytes memory runtime = abi.encodePacked(hex"00", key);
        bytes memory init = abi.encodePacked(hex"63", uint32(runtime.length), hex"80600E6000396000F3", runtime);
        uint256 g0 = gasleft();
        assembly {
            at := create2(0, add(init, 32), mload(init), salt)
        }
        gasUsed = g0 - gasleft();
        require(at != address(0) && at.code.length == runtime.length, "create2");
    }

    /// @notice Copy `len` key bytes from a code-stored key at `at` (EXTCODECOPY from offset 1) into memory; returns
    ///         the gas and the keccak256 of what was read.
    function readCode(address at, uint256 len) external returns (uint256 gasUsed, bytes32 digest) {
        uint256 g0 = gasleft();
        bytes memory out = new bytes(len);
        assembly {
            extcodecopy(at, add(out, 32), 1, len)
        }
        digest = keccak256(out);
        gasUsed = g0 - gasleft();
    }

    /// @notice Record keccak256(key) as the commitment of `id` (one fresh slot); returns the gas.
    function commit(bytes32 id, bytes calldata key) external returns (uint256 gasUsed) {
        uint256 g0 = gasleft();
        commitments[id] = keccak256(key);
        gasUsed = g0 - gasleft();
    }

    /// @notice Check a key passed in calldata against its recorded commitment: keccak256 over the calldata copy plus
    ///         one cold SLOAD, the check a caller of a calldata-key verifier performs before trusting the key.
    function checkCommitment(bytes32 id, bytes calldata key) external returns (bool ok, uint256 gasUsed) {
        uint256 g0 = gasleft();
        ok = commitments[id] == keccak256(key);
        gasUsed = g0 - gasleft();
    }
}
