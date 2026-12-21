// Local chain for the Agent Wallet M2 suite only (contracts/test/wallet-module.test.mjs):
// Hardhat Network (EDR) in-process, Avalanche Fuji's chain id, Cancun EVM.
// Nothing here compiles: scripts/compile-wallet.mjs owns the build.
module.exports = {
  networks: {
    hardhat: {
      chainId: 43113,
      hardfork: "cancun",
      accounts: { count: 12, accountsBalance: "1000000000000000000000000" },
    },
  },
};
