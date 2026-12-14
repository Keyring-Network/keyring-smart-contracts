// SPDX-License-Identifier: MIT
pragma solidity 0.8.22;

import {Initializable} from "@openzeppelin-contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin-contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin-contracts-upgradeable/access/AccessControlUpgradeable.sol";
import {IKeyringCore} from "../interfaces/IKeyringCore.sol";
import {ISignatureChecker} from "../interfaces/ISignatureChecker.sol";

/**
 * @title KeyringCoreV2
 * @notice Storage-layout snapshot of KeyringCore v2 (commit 32bddeb) used by
 *         OpenZeppelin Foundry Upgrades to verify append-only UUPS upgrade safety.
 */
contract KeyringCoreV2 is Initializable, UUPSUpgradeable, AccessControlUpgradeable {
    bytes32 public constant KEY_MANAGER_ROLE = keccak256("KEY_MANAGER_ROLE");
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");
    bytes32 public constant BLACKLIST_MANAGER_ROLE = keccak256("BLACKLIST_MANAGER_ROLE");
    bytes32 public constant OPERATOR_ROLE = keccak256("OPERATOR_ROLE");

    /// @custom:oz-upgrades-unsafe-allow state-variable-immutable
    uint64 private immutable CURRENT_VERSION;

    /// @dev Slot 0: Mapping from key hash to key entry.
    mapping(bytes32 => IKeyringCore.KeyEntry) internal _keys;

    /// @dev Slot 1: Mapping from policy ID and address to entity data.
    mapping(uint256 => mapping(address => IKeyringCore.EntityData)) internal _entityData;

    /// @dev Slot 2: Signature checker.
    ISignatureChecker public signatureChecker;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        CURRENT_VERSION = 2;
        _disableInitializers();
    }

    function initialize(
        address _signatureChecker,
        address _admin,
        address _keyManager,
        address _upgrader,
        address _blacklistManager,
        address _operator
    ) public initializer {
        if (
            _admin == address(0) || _keyManager == address(0) || _upgrader == address(0)
                || _blacklistManager == address(0) || _operator == address(0)
        ) {
            revert IKeyringCore.ErrAddressZero();
        }

        __UUPSUpgradeable_init();
        __AccessControl_init();

        _grantRole(DEFAULT_ADMIN_ROLE, _admin);
        _grantRole(KEY_MANAGER_ROLE, _keyManager);
        _grantRole(UPGRADER_ROLE, _upgrader);
        _grantRole(BLACKLIST_MANAGER_ROLE, _blacklistManager);
        _grantRole(OPERATOR_ROLE, _operator);

        if (_signatureChecker == address(0)) {
            revert IKeyringCore.ErrInvalidSignatureChecker();
        }
        signatureChecker = ISignatureChecker(_signatureChecker);
    }

    function reinitialize(address _signatureChecker)
        public
        onlyRole(DEFAULT_ADMIN_ROLE)
        reinitializer(CURRENT_VERSION)
    {
        if (_signatureChecker == address(0)) {
            revert IKeyringCore.ErrInvalidSignatureChecker();
        }
        signatureChecker = ISignatureChecker(_signatureChecker);
    }

    function registerKey(uint256 validFrom, uint256 validTo, bytes memory key) external onlyRole(KEY_MANAGER_ROLE) {
        if (validTo <= validFrom) {
            revert IKeyringCore.ErrInvalidKeyRegistration("IVP");
        }
        if (validTo < block.timestamp) {
            revert IKeyringCore.ErrInvalidKeyRegistration("EXP");
        }
        bytes32 keyHash = keccak256(key);
        if (_keys[keyHash].isValid) {
            revert IKeyringCore.ErrInvalidKeyRegistration("KAR");
        }
        _keys[keyHash] = IKeyringCore.KeyEntry(true, uint64(validFrom), uint64(validTo));
    }

    function createCredential(
        address tradingAddress,
        uint256 policyId,
        uint256 chainId,
        uint256 validUntil,
        uint256 cost,
        bytes calldata key,
        bytes calldata signature,
        bytes calldata backdoor
    ) public payable {
        if (msg.value != cost) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "VAL");
        }
        if (cost == 0) {
            revert IKeyringCore.ErrCostNotSufficient(policyId, tradingAddress, "COST");
        }
        if (policyId > type(uint24).max) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "PID");
        }
        if (validUntil > type(uint32).max) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "BVU");
        }
        if (cost > type(uint128).max) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "CST");
        }
        if (chainId != block.chainid) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "CHAINID");
        }
        if (!signatureChecker.checkSignature(tradingAddress, policyId, validUntil, cost, key, signature, backdoor)) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "SIG");
        }
        uint256 currentTime = block.timestamp;
        {
            IKeyringCore.KeyEntry memory entry = _keys[keccak256(key)];
            if (!(entry.isValid && currentTime >= entry.validFrom && currentTime <= entry.validTo)) {
                revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "BDK");
            }
        }
        if (validUntil < currentTime) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "EXP");
        }
        IKeyringCore.EntityData memory ed = _entityData[policyId][tradingAddress];
        if (ed.blacklisted) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "BLK");
        }
        if (validUntil <= ed.exp) {
            revert IKeyringCore.ErrInvalidCredential(policyId, tradingAddress, "STL");
        }
        ed.exp = uint64(validUntil);
        _entityData[policyId][tradingAddress] = ed;
    }

    function checkCredential(uint256 policyId, address entity_) public view returns (bool) {
        IKeyringCore.EntityData memory ed = _entityData[policyId][entity_];
        return !ed.blacklisted && ed.exp > block.timestamp;
    }

    function _authorizeUpgrade(address newImplementation) internal override onlyRole(UPGRADER_ROLE) {}
}
