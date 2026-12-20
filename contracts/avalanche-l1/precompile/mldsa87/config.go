// Package mldsa87 implements an Avalanche Subnet-EVM custom precompile for
// FIPS 204 ML-DSA-87 signature verification and KEYflower SPKI SHA-384
// identity binding (IMlDsa87Verifier at 0x0300000000000000000000000000000000000087).
package mldsa87

import (
	"github.com/ava-labs/subnet-evm/precompile/precompileconfig"
)

var _ precompileconfig.Config = (*Config)(nil)

// Config activates the ML-DSA-87 verifier precompile at BlockTimestamp.
// Enable in Subnet-EVM genesis under "mlDsa87VerifierConfig": { "blockTimestamp": 0 }.
type Config struct {
	precompileconfig.Upgrade
}

// NewConfig returns a Config activating the precompile at blockTimestamp.
func NewConfig(blockTimestamp *uint64) *Config {
	return &Config{
		Upgrade: precompileconfig.Upgrade{BlockTimestamp: blockTimestamp},
	}
}

// NewDisableConfig disables the precompile at blockTimestamp.
func NewDisableConfig(blockTimestamp *uint64) *Config {
	return &Config{
		Upgrade: precompileconfig.Upgrade{
			BlockTimestamp: blockTimestamp,
			Disable:        true,
		},
	}
}

func (*Config) Key() string { return ConfigKey }

func (c *Config) Verify(precompileconfig.ChainConfig) error { return nil }

func (c *Config) Equal(cfg precompileconfig.Config) bool {
	other, ok := cfg.(*Config)
	if !ok {
		return false
	}
	return c.Upgrade.Equal(&other.Upgrade)
}
