// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
// Pulls the real, unmodified ERC-4337 EntryPoint v0.7.0 (eth-infinitism) into the build.
import {EntryPoint} from "@account-abstraction/contracts/core/EntryPoint.sol";
import {IPaymaster} from "@account-abstraction/contracts/interfaces/IPaymaster.sol";
import {IEntryPoint} from "@account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "@account-abstraction/contracts/interfaces/PackedUserOperation.sol";

/// Testnet stablecoin stand-in (6 decimals). `setFailMode(true)` makes transfer
/// return false without reverting, to prove the module checks ERC-20 results.
contract MockStablecoin is ERC20 {
    bool public failMode;

    constructor() ERC20("Test USD", "tUSD") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setFailMode(bool on) external {
        failMode = on;
    }

    function transfer(address to, uint256 amount) public override returns (bool) {
        if (failMode) return false;
        return super.transfer(to, amount);
    }
}

/// An allowlisted merchant contract the agent may CALL (payable).
contract MockMerchant {
    event Bought(address indexed buyer, uint256 sku, uint256 value, bytes memo);

    function buy(uint256 sku, bytes calldata memo) external payable {
        emit Bought(msg.sender, sku, msg.value, memo);
    }
}

/// A hostile payee: on receiving native coin it replays a stored module call.
/// Used to prove a payee cannot re-enter the module to spend twice.
contract ReentrantPayee {
    address public target;
    bytes public payload;
    bool public reentered;
    bool public reentrySucceeded;

    function arm(address target_, bytes calldata payload_) external {
        target = target_;
        payload = payload_;
    }

    receive() external payable {
        if (target != address(0) && !reentered) {
            reentered = true;
            (bool ok,) = target.call(payload);
            reentrySucceeded = ok;
        }
    }
}

/// F3 test sponsor: pays every UserOp from its EntryPoint deposit and charges
/// the account nothing (empty context, so no postOp).
contract MockSponsorPaymaster is IPaymaster {
    IEntryPoint public immutable entryPoint;
    uint256 public sponsored;

    constructor(IEntryPoint ep) {
        entryPoint = ep;
    }

    function deposit() external payable {
        entryPoint.depositTo{value: msg.value}(address(this));
    }

    function validatePaymasterUserOp(PackedUserOperation calldata, bytes32, uint256)
        external
        returns (bytes memory context, uint256 validationData)
    {
        require(msg.sender == address(entryPoint), "only EntryPoint");
        sponsored++;
        return ("", 0);
    }

    function postOp(PostOpMode, bytes calldata, uint256, uint256) external view {
        require(msg.sender == address(entryPoint), "only EntryPoint");
    }
}
