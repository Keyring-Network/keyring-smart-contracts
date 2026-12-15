// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import {Test} from "forge-std/Test.sol";
import {Upgrades} from "openzeppelin-foundry-upgrades/Upgrades.sol";
import {Options} from "openzeppelin-foundry-upgrades/Options.sol";
import {IAccessControl} from "@openzeppelin-contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {IKeyringCore} from "../../src/interfaces/IKeyringCore.sol";
import {KeyringCore} from "../../src/KeyringCore.sol";
import {KeyringCoreV2} from "../../src/referenceContract/KeyringCoreV2.sol";
import {EIP191SignatureChecker} from "../../src/signatureCheckers/EIP191SignatureChecker.sol";
import {RSASignatureChecker} from "../../src/signatureCheckers/RSASignatureChecker.sol";
import {AlwaysValidSignatureChecker} from "../mocks/AlwaysValidSignatureChecker.sol";

contract KeyringCoreSecurityTest is Test {
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    KeyringCore internal keyringCore;
    AlwaysValidSignatureChecker internal mockChecker;
    EIP191SignatureChecker internal eip191Checker;
    RSASignatureChecker internal rsaChecker;

    address internal admin = address(this);
    address internal keyManager = address(0x101);
    address internal upgrader = address(0x102);
    address internal blacklistManager = address(0x103);
    address internal operator = address(0x104);
    address internal attacker = address(0x105);
    address internal user = address(0x201);
    address internal userB = address(0x202);

    uint256 internal constant POLICY_ID = 7;
    uint256 internal constant COST = 0.01 ether;

    bytes internal key1 = hex"a1b2c3d4";
    bytes internal key2 = hex"e5f60708";

    function setUp() public {
        vm.warp(1_700_000_000);
        mockChecker = new AlwaysValidSignatureChecker();
        eip191Checker = new EIP191SignatureChecker();
        rsaChecker = new RSASignatureChecker();

        address proxy = Upgrades.deployUUPSProxy(
            "KeyringCore.sol",
            abi.encodeCall(
                KeyringCore.initialize, (address(mockChecker), admin, keyManager, upgrader, blacklistManager, operator)
            )
        );
        keyringCore = KeyringCore(proxy);

        vm.startPrank(keyManager);
        keyringCore.registerKey(block.timestamp, block.timestamp + 30 days, key1);
        keyringCore.registerKey(block.timestamp, block.timestamp + 30 days, key2);
        vm.stopPrank();
    }

    // =========================================================================
    // H5: Key Revocation invalidates existing credentials
    // =========================================================================

    function test_H5_RevokeKeyInvalidatesExistingCredential() public {
        uint256 validUntil = block.timestamp + 7 days;
        keyringCore.createCredential{value: COST}(user, POLICY_ID, block.chainid, validUntil, COST, key1, hex"01", "");
        keyringCore.createCredential{value: COST}(userB, POLICY_ID, block.chainid, validUntil, COST, key2, hex"02", "");

        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
        assertTrue(keyringCore.checkCredential(user, uint32(POLICY_ID)));
        assertTrue(keyringCore.checkCredential(POLICY_ID, user, userB));
        assertEq(keyringCore.credentialKeyHash(POLICY_ID, user), keccak256(key1));
        assertEq(keyringCore.credentialIssuedAt(POLICY_ID, user), uint64(block.timestamp));

        // Revoking key1 immediately invalidates user's credential but leaves userB (key2) intact.
        vm.prank(keyManager);
        keyringCore.revokeKey(keccak256(key1));

        assertFalse(keyringCore.checkCredential(POLICY_ID, user));
        assertFalse(keyringCore.checkCredential(user, uint32(POLICY_ID)));
        assertFalse(keyringCore.checkCredential(POLICY_ID, user, userB));
        assertTrue(keyringCore.checkCredential(POLICY_ID, userB));

        // Re-issuing a credential with active key2 restores validity.
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, validUntil + 1 days, COST, key2, hex"03", ""
        );
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
        assertEq(keyringCore.credentialKeyHash(POLICY_ID, user), keccak256(key2));
    }

    function test_H5_CanReissueShorterCredentialAfterKeyRevocationAndTightenedLifetime() public {
        // Attacker with compromised key1 mints a max-lifetime (365-day) credential for victim.
        uint256 compromisedExp = block.timestamp + 365 days;
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, compromisedExp, COST, key1, hex"01", ""
        );
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));

        // Incident response: revoke compromised key1 and tighten maxCredentialLifetime to 14 days.
        vm.prank(keyManager);
        keyringCore.revokeKey(keccak256(key1));
        keyringCore.setMaxCredentialLifetime(14 days);
        assertFalse(keyringCore.checkCredential(POLICY_ID, user));

        // Victim can immediately be re-issued a shorter (7-day) credential with healthy key2.
        uint256 shorterExp = block.timestamp + 7 days;
        keyringCore.createCredential{value: COST}(user, POLICY_ID, block.chainid, shorterExp, COST, key2, hex"02", "");
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
        assertEq(keyringCore.entityExp(POLICY_ID, user), shorterExp);
        assertEq(keyringCore.credentialKeyHash(POLICY_ID, user), keccak256(key2));

        // Active credential still rejects downgrade (STL).
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidCredential.selector, POLICY_ID, user, "STL"));
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, shorterExp - 1 days, COST, key2, hex"03", ""
        );
    }

    function test_H5_NaturalKeyExpiryDoesNotInvalidateExistingCredential() public {
        uint256 validUntil = block.timestamp + 60 days;
        keyringCore.createCredential{value: COST}(user, POLICY_ID, block.chainid, validUntil, COST, key1, hex"01", "");

        // Warp past key1.validTo (30 days) while credential is still valid (60 days).
        vm.warp(block.timestamp + 31 days);
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
    }

    // =========================================================================
    // H5: Max Credential Lifetime enforcement & configuration
    // =========================================================================

    function test_H5_MaxCredentialLifetimeEnforced() public {
        assertEq(keyringCore.maxCredentialLifetime(), 365 days);

        // Exact boundary succeeds.
        uint256 exactBoundary = block.timestamp + 365 days;
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, exactBoundary, COST, key1, hex"01", ""
        );
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));

        // 1 second over boundary reverts with LIF.
        uint256 overBoundary = block.timestamp + 365 days + 1;
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidCredential.selector, POLICY_ID, userB, "LIF"));
        keyringCore.createCredential{value: COST}(
            userB, POLICY_ID, block.chainid, overBoundary, COST, key1, hex"02", ""
        );
    }

    function test_H5_AdminCanTightenMaxCredentialLifetime() public {
        vm.expectEmit(false, false, false, true, address(keyringCore));
        emit IKeyringCore.MaxCredentialLifetimeUpdated(365 days, 14 days);
        keyringCore.setMaxCredentialLifetime(14 days);
        assertEq(keyringCore.maxCredentialLifetime(), 14 days);

        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidCredential.selector, POLICY_ID, user, "LIF"));
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, block.timestamp + 14 days + 1, COST, key1, hex"01", ""
        );

        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, block.timestamp + 14 days, COST, key1, hex"02", ""
        );
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
    }

    function test_H5_SetMaxCredentialLifetimeValidationAndAuth() public {
        vm.expectRevert(IKeyringCore.ErrInvalidMaxCredentialLifetime.selector);
        keyringCore.setMaxCredentialLifetime(0);

        vm.expectRevert(IKeyringCore.ErrInvalidMaxCredentialLifetime.selector);
        keyringCore.setMaxCredentialLifetime(365 days + 1);

        bytes32 adminRole = keyringCore.DEFAULT_ADMIN_ROLE();
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, adminRole)
        );
        vm.prank(attacker);
        keyringCore.setMaxCredentialLifetime(30 days);
    }

    function test_H5_DefaultLifetimeEnforcedEvenWhenStorageSlotIsZero() public {
        // Simulate an upgraded proxy where slot 6 (maxCredentialLifetime) is 0.
        vm.store(address(keyringCore), bytes32(uint256(6)), bytes32(0));
        assertEq(keyringCore.maxCredentialLifetime(), 0);

        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidCredential.selector, POLICY_ID, user, "LIF"));
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, block.timestamp + 365 days + 1, COST, key1, hex"01", ""
        );
    }

    // =========================================================================
    // H5: Global incident cut-off (minValidIssuedAt)
    // =========================================================================

    function test_H5_MinValidIssuedAtCutoff() public {
        uint256 t0 = block.timestamp;
        uint256 validUntil = t0 + 30 days;
        keyringCore.createCredential{value: COST}(user, POLICY_ID, block.chainid, validUntil, COST, key1, hex"01", "");
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));

        // Non-admin cannot set cut-off.
        bytes32 adminRole = keyringCore.DEFAULT_ADMIN_ROLE();
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, adminRole)
        );
        vm.prank(attacker);
        keyringCore.setMinValidIssuedAt(uint64(t0 + 1));

        // Admin sets cut-off after t0 -> invalidates user's credential immediately.
        vm.expectEmit(false, false, false, true, address(keyringCore));
        emit IKeyringCore.MinValidIssuedAtUpdated(0, uint64(t0 + 10));
        keyringCore.setMinValidIssuedAt(uint64(t0 + 10));
        assertFalse(keyringCore.checkCredential(POLICY_ID, user));

        // New credential issued at cut-off time passes.
        vm.warp(t0 + 10);
        keyringCore.createCredential{value: COST}(userB, POLICY_ID, block.chainid, validUntil, COST, key1, hex"02", "");
        assertTrue(keyringCore.checkCredential(POLICY_ID, userB));
        assertFalse(keyringCore.checkCredential(POLICY_ID, user));

        // Clearing cut-off to 0 restores unexpired user credential.
        keyringCore.setMinValidIssuedAt(0);
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
    }

    // =========================================================================
    // M2: Signature checker safety (event & zero-address rejection)
    // =========================================================================

    function test_M2_SetSignatureCheckerEmitsEventAndRejectsZero() public {
        vm.expectRevert(IKeyringCore.ErrInvalidSignatureChecker.selector);
        keyringCore.setSignatureChecker(address(0));

        bytes32 adminRole = keyringCore.DEFAULT_ADMIN_ROLE();
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, adminRole)
        );
        vm.prank(attacker);
        keyringCore.setSignatureChecker(address(rsaChecker));

        vm.expectEmit(true, true, false, false, address(keyringCore));
        emit IKeyringCore.SignatureCheckerUpdated(address(mockChecker), address(rsaChecker));
        keyringCore.setSignatureChecker(address(rsaChecker));
        assertEq(address(keyringCore.signatureChecker()), address(rsaChecker));
    }

    // =========================================================================
    // L2: EIP191SignatureChecker hardening (zero signer, low-s, canonical v)
    // =========================================================================

    function test_L2_EIP191RejectsHighSAndNonCanonicalV() public {
        uint256 signerPk = 0xBEEF1234;
        bytes memory signerKey = abi.encodePacked(vm.addr(signerPk));
        uint256 validUntil = block.timestamp + 1 days;

        bytes32 digest = keccak256(
            abi.encodePacked(
                "\x19Ethereum Signed Message:\n32",
                keccak256(eip191Checker.packMessage(user, POLICY_ID, validUntil, COST, hex"1234"))
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, digest);
        assertTrue(v == 27 || v == 28);
        assertLe(uint256(s), 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0);

        bytes memory canonicalSig = abi.encodePacked(r, s, v);
        bytes memory malleableSig =
            abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), v == 27 ? uint8(28) : uint8(27));

        assertTrue(eip191Checker.checkSignature(user, POLICY_ID, validUntil, COST, signerKey, canonicalSig, hex"1234"));
        assertFalse(eip191Checker.checkSignature(user, POLICY_ID, validUntil, COST, signerKey, malleableSig, hex"1234"));

        // Non-canonical v (0 or 1 instead of 27 or 28, or 29) must be rejected.
        assertFalse(
            eip191Checker.checkSignature(
                user, POLICY_ID, validUntil, COST, signerKey, abi.encodePacked(r, s, uint8(v - 27)), hex"1234"
            )
        );
        assertFalse(
            eip191Checker.checkSignature(
                user, POLICY_ID, validUntil, COST, signerKey, abi.encodePacked(r, s, uint8(29)), hex"1234"
            )
        );

        // End-to-end through KeyringCore: malleable signature reverts with SIG.
        keyringCore.setSignatureChecker(address(eip191Checker));
        vm.prank(keyManager);
        keyringCore.registerKey(block.timestamp, block.timestamp + 1 days, signerKey);

        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidCredential.selector, POLICY_ID, user, "SIG"));
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, validUntil, COST, signerKey, malleableSig, hex"1234"
        );

        // Canonical signature succeeds once.
        keyringCore.createCredential{value: COST}(
            user, POLICY_ID, block.chainid, validUntil, COST, signerKey, canonicalSig, hex"1234"
        );
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
    }

    function test_L2_EIP191RejectsZeroSignerAndInvalidLengths() public view {
        uint256 validUntil = block.timestamp + 1 days;
        bytes memory zeroSig = new bytes(65);
        zeroSig[64] = bytes1(uint8(27));

        // Zero signer address with invalid signature (ecrecover == address(0)) must be rejected.
        assertFalse(
            eip191Checker.checkSignature(
                user, POLICY_ID, validUntil, COST, abi.encodePacked(address(0)), zeroSig, hex"1234"
            )
        );

        // Invalid lengths return false cleanly without reverting.
        assertFalse(eip191Checker.checkSignature(user, POLICY_ID, validUntil, COST, hex"1234", zeroSig, hex"1234"));
        assertFalse(
            eip191Checker.checkSignature(
                user, POLICY_ID, validUntil, COST, abi.encodePacked(address(0x1111)), hex"1234", hex"1234"
            )
        );
    }

    // =========================================================================
    // L3: RSASignatureChecker hardening (modulus >= 128 bytes, s < N)
    // =========================================================================

    function test_L3_RSARejectsShortAndLeadingZeroModulus() public view {
        bytes memory e = hex"03";
        bytes32 dummyHash = keccak256("dummy");

        // Short modulus (< 128 bytes: 64 bytes and 127 bytes) must return false.
        bytes memory shortMod64 = new bytes(64);
        shortMod64[0] = 0xff;
        assertFalse(rsaChecker.pkcs1Sha256(dummyHash, new bytes(64), e, shortMod64));

        bytes memory shortMod127 = new bytes(127);
        shortMod127[0] = 0xff;
        assertFalse(rsaChecker.pkcs1Sha256(dummyHash, new bytes(127), e, shortMod127));

        // 128-byte modulus with leading zero byte must return false.
        bytes memory leadingZeroMod = new bytes(128);
        leadingZeroMod[64] = 0xff;
        assertFalse(rsaChecker.pkcs1Sha256(dummyHash, new bytes(128), e, leadingZeroMod));
    }

    function test_L3_RSARejectsSignatureGeModulus() public view {
        // Real 128-byte RSA key and valid signature from existing E2E fixture.
        bytes memory modulus =
            hex"ab067f172127a5f2611960c158f33de52ae940c7313d0c3ad95031d5a7a86142ea8f2500f4206d1c67087d4c60e0046c723f07aef45156d42f7155a461dcafb3cf3d2fa6b8cb77d8abecd834c9cf9769709414d85a5030f161e512981cf4534f3c6ea19286f08e53affa0155b5e9376efefb34a38bd8d8168bd0ba63542aa933";
        bytes memory validSig =
            hex"52646d189f3467cab366080801ad7e9903a98077ddd83a9e574d1596b0361c027b1419bf655b8b84a4a4691a5bca9cb0be012b52816d4d6411b9cbd9d9070a3dc4167f14423c7f4f508d0a1e853c75dc3ff89d8a25b890409d2b9044954bcd58dbe255380ff3443197b67580421281ba3caaf96bb555636d686180e1457a15d3";
        bytes memory e = hex"03";
        bytes32 realHash = sha256(
            abi.encodePacked(
                address(0x0123456789abcDEF0123456789abCDef01234567),
                uint8(0),
                uint24(123456),
                uint32(1625247600),
                uint32(1627849600),
                uint160(1 ether),
                hex"6578616d706c655f6261636b646f6f725f64617461"
            )
        );

        // Baseline: canonical validSig (< modulus) succeeds.
        assertTrue(rsaChecker.pkcs1Sha256(realHash, validSig, e, modulus));

        // s == N must return false.
        assertFalse(rsaChecker.pkcs1Sha256(realHash, modulus, e, modulus));

        // s == N + 1 must return false.
        bytes memory modPlusOne = bytes.concat(modulus);
        modPlusOne[127] = bytes1(uint8(modPlusOne[127]) + 1);
        assertFalse(rsaChecker.pkcs1Sha256(realHash, modPlusOne, e, modulus));

        // s == validSig + N (mathematically congruent mod N, fits in 128 bytes) must return false.
        bytes memory sigPlusMod = _addBigEndian(validSig, modulus);
        assertFalse(rsaChecker.pkcs1Sha256(realHash, sigPlusMod, e, modulus));
    }

    // =========================================================================
    // L3: registerKey validation (empty, all-zero, bounds, uint64 overflow)
    // =========================================================================

    function test_L3_RegisterKeyValidation() public {
        uint256 validFrom = block.timestamp;
        uint256 validTo = block.timestamp + 1 days;

        vm.startPrank(keyManager);

        // Empty key
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidKeyRegistration.selector, "KEY"));
        keyringCore.registerKey(validFrom, validTo, "");

        // All-zero key (20 bytes and 128 bytes)
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidKeyRegistration.selector, "KEY"));
        keyringCore.registerKey(validFrom, validTo, new bytes(20));

        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidKeyRegistration.selector, "KEY"));
        keyringCore.registerKey(validFrom, validTo, new bytes(128));

        // validFrom >= validTo
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidKeyRegistration.selector, "IVP"));
        keyringCore.registerKey(validTo, validTo, hex"1234");

        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidKeyRegistration.selector, "IVP"));
        keyringCore.registerKey(validTo + 1, validTo, hex"1234");

        // uint64 overflow on validTo
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidKeyRegistration.selector, "OVF"));
        keyringCore.registerKey(validFrom, uint256(type(uint64).max) + 1, hex"1234");

        // uint64 overflow on validFrom
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidKeyRegistration.selector, "OVF"));
        keyringCore.registerKey(uint256(type(uint64).max) + 1, uint256(type(uint64).max) + 10, hex"1234");

        vm.stopPrank();
    }

    // =========================================================================
    // L4: Signature consumption prevents replay after unblacklistEntity
    // =========================================================================

    function test_L4_CannotReplaySignatureAfterUnblacklist() public {
        uint256 validUntil = block.timestamp + 7 days;
        bytes memory sig1 = hex"deadbeef01";
        bytes memory sig2 = hex"deadbeef02";

        // Failed createCredential (wrong value) does not consume sig1.
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidCredential.selector, POLICY_ID, user, "VAL"));
        keyringCore.createCredential{value: COST - 1}(user, POLICY_ID, block.chainid, validUntil, COST, key1, sig1, "");
        assertFalse(keyringCore.isSignatureUsed(keccak256(sig1)));

        // Valid credential creation consumes sig1.
        keyringCore.createCredential{value: COST}(user, POLICY_ID, block.chainid, validUntil, COST, key1, sig1, "");
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
        assertTrue(keyringCore.isSignatureUsed(keccak256(sig1)));

        // Blacklist then unblacklist resets ed.exp to 0.
        vm.startPrank(blacklistManager);
        keyringCore.blacklistEntity(POLICY_ID, user);
        assertFalse(keyringCore.checkCredential(POLICY_ID, user));
        keyringCore.unblacklistEntity(POLICY_ID, user);
        vm.stopPrank();

        assertEq(keyringCore.entityExp(POLICY_ID, user), 0);
        assertFalse(keyringCore.checkCredential(POLICY_ID, user));

        // Replaying old sig1 MUST revert with REP even though ed.exp is 0 and validUntil is still in the future.
        vm.expectRevert(abi.encodeWithSelector(IKeyringCore.ErrInvalidCredential.selector, POLICY_ID, user, "REP"));
        keyringCore.createCredential{value: COST}(user, POLICY_ID, block.chainid, validUntil, COST, key1, sig1, "");

        // Fresh signature sig2 succeeds cleanly.
        keyringCore.createCredential{value: COST}(user, POLICY_ID, block.chainid, validUntil, COST, key1, sig2, "");
        assertTrue(keyringCore.checkCredential(POLICY_ID, user));
    }

    // =========================================================================
    // M3: Storage layout preservation across live V2 -> V3 UUPS upgrade
    // =========================================================================

    function test_M3_UpgradeFromV2PreservesStorageAndEnablesNewControls() public {
        address v2Checker = address(new AlwaysValidSignatureChecker());
        address proxy = Upgrades.deployUUPSProxy(
            "KeyringCoreV2.sol",
            abi.encodeCall(
                KeyringCoreV2.initialize, (v2Checker, admin, keyManager, upgrader, blacklistManager, operator)
            )
        );
        KeyringCoreV2 v2 = KeyringCoreV2(proxy);
        v2.reinitialize(v2Checker);

        // Populate pre-upgrade V2 state (slots 0, 1, 2).
        uint256 keyValidFrom = block.timestamp;
        uint256 keyValidTo = block.timestamp + 30 days;
        uint256 credExp = block.timestamp + 10 days;

        vm.prank(keyManager);
        v2.registerKey(keyValidFrom, keyValidTo, key1);
        v2.createCredential{value: COST}(user, POLICY_ID, block.chainid, credExp, COST, key1, hex"aa", "");
        assertTrue(v2.checkCredential(POLICY_ID, user));

        // Verify slot 2 holds v2Checker before upgrade.
        assertEq(address(uint160(uint256(vm.load(proxy, bytes32(uint256(2)))))), v2Checker);

        // Upgrade proxy V2 -> V3 with OpenZeppelin referenceContract validation against KeyringCoreV2.
        address v3Checker = address(new AlwaysValidSignatureChecker());
        Options memory upgradeOpts;
        upgradeOpts.referenceContract = "KeyringCoreV2.sol";

        vm.startPrank(upgrader);
        Upgrades.upgradeProxy(proxy, "KeyringCore.sol", "", upgradeOpts);
        vm.stopPrank();

        KeyringCore v3 = KeyringCore(proxy);
        v3.reinitialize(v3Checker);

        // Pre-upgrade slots 0, 1, 2 preserved and signatureChecker updated in slot 2.
        assertEq(address(v3.signatureChecker()), v3Checker);
        assertEq(address(uint160(uint256(vm.load(proxy, bytes32(uint256(2)))))), v3Checker);

        IKeyringCore.KeyEntry memory kd = v3.keyDetails(keccak256(key1));
        assertTrue(kd.isValid);
        assertEq(kd.validFrom, keyValidFrom);
        assertEq(kd.validTo, keyValidTo);

        IKeyringCore.EntityData memory ed = v3.entityData(POLICY_ID, user);
        assertFalse(ed.blacklisted);
        assertEq(ed.exp, credExp);

        // Legacy V2 credential remains valid while minValidIssuedAt == 0.
        assertTrue(v3.checkCredential(POLICY_ID, user));
        assertEq(v3.maxCredentialLifetime(), 365 days);

        // Incident cut-off invalidates even legacy V2 credentials (issuedAt == 0 < minValidIssuedAt).
        v3.setMinValidIssuedAt(uint64(block.timestamp));
        assertFalse(v3.checkCredential(POLICY_ID, user));

        // Legacy V2 credential with unbounded expiry (> 365 days) can also be cleanly replaced after cut-off.
        uint256 unboundedV2Exp = block.timestamp + 730 days;
        assertGt(unboundedV2Exp, block.timestamp + 365 days);
        // Simulate another V2 user whose legacy exp exceeded 365 days before upgrade.
        bytes32 legacySlot = keccak256(abi.encode(userB, keccak256(abi.encode(POLICY_ID, uint256(1)))));
        // EntityData packs blacklisted (bool, offset 0) and exp (uint64, offset 1 byte = << 8).
        vm.store(proxy, legacySlot, bytes32(unboundedV2Exp << 8));
        assertEq(v3.entityExp(POLICY_ID, userB), unboundedV2Exp);
        assertFalse(v3.checkCredential(POLICY_ID, userB));

        // Re-issuing a fresh 5-day V3 credential for userB succeeds despite legacy exp > 365 days.
        uint256 freshExp = block.timestamp + 5 days;
        v3.createCredential{value: COST}(userB, POLICY_ID, block.chainid, freshExp, COST, key1, hex"bb", "");
        assertTrue(v3.checkCredential(POLICY_ID, userB));
        assertEq(v3.entityExp(POLICY_ID, userB), freshExp);

        vm.prank(keyManager);
        v3.revokeKey(keccak256(key1));
        assertFalse(v3.checkCredential(POLICY_ID, userB));
    }

    function _addBigEndian(bytes memory a, bytes memory b) internal pure returns (bytes memory out) {
        require(a.length == b.length, "Length mismatch");
        uint256 len = a.length;
        out = new bytes(len);
        uint256 carry = 0;
        for (uint256 i = len; i > 0; i--) {
            uint256 sum = uint256(uint8(a[i - 1])) + uint256(uint8(b[i - 1])) + carry;
            out[i - 1] = bytes1(uint8(sum & 0xff));
            carry = sum >> 8;
        }
        require(carry == 0, "Overflow");
    }
}
