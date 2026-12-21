// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/// Agent Wallet M5 testnet pilot stablecoin (6 decimals, no value).
/// Unlike `MockStablecoin` (test suites only), minting is owner-only and there
/// is no fail switch, so nobody on a public testnet can grief the pilot by
/// flipping transfers to `false` or inflating the account's balance.
/// Use Circle's Fuji USDC instead with `deploy-wallet-fuji.mjs deploy --stablecoin 0x…`.
contract PilotStablecoin is ERC20, Ownable {
    constructor(address initialOwner) ERC20("KEYflower Pilot USD", "tUSD") Ownable(initialOwner) {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
}
