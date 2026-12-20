package mldsa87

import (
	"fmt"

	"github.com/ava-labs/subnet-evm/precompile/contract"
	"github.com/ava-labs/subnet-evm/precompile/modules"
	"github.com/ava-labs/subnet-evm/precompile/precompileconfig"
	"github.com/ethereum/go-ethereum/common"
)

var _ contract.Configurator = (*configurator)(nil)

// ConfigKey is the genesis/upgrade JSON key enabling this precompile.
const ConfigKey = "mlDsa87VerifierConfig"

// ContractAddress is the canonical Avalanche L1 custom precompile address
// inside Subnet-EVM's reserved user custom precompile range (0x0300...0000 -
// 0x03ff...ffff). The trailing 0x87 denotes FIPS 204 ML-DSA-87.
var ContractAddress = common.HexToAddress("0x0300000000000000000000000000000000000087")

// Module registers the ML-DSA-87 verifier precompile with Subnet-EVM.
var Module = modules.Module{
	ConfigKey:    ConfigKey,
	Address:      ContractAddress,
	Contract:     MlDsa87VerifierPrecompile,
	Configurator: &configurator{},
}

type configurator struct{}

func init() {
	if err := modules.RegisterModule(Module); err != nil {
		panic(err)
	}
}

func (*configurator) MakeConfig() precompileconfig.Config {
	return new(Config)
}

func (*configurator) Configure(
	_ precompileconfig.ChainConfig,
	cfg precompileconfig.Config,
	_ contract.StateDB,
	_ contract.ConfigurationBlockContext,
) error {
	if _, ok := cfg.(*Config); !ok {
		return fmt.Errorf("expected config type %T, got %T", &Config{}, cfg)
	}
	return nil
}
