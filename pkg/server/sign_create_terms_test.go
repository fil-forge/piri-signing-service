package server_test

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	"github.com/fil-forge/piri-signing-service/pkg/server"
	"github.com/fil-forge/piri-signing-service/pkg/storageterms"
)

var (
	listedPayee   = common.HexToAddress("0x1111111111111111111111111111111111111111")
	unlistedPayee = common.HexToAddress("0x2222222222222222222222222222222222222222")
	termsA        = termsID(0xa1)
	termsB        = termsID(0xb2)
	termsDefault  = termsID(0xd3)
)

func termsID(b byte) storageterms.ID {
	var id storageterms.ID
	id[31] = b
	return id
}

func startWithPolicy(t *testing.T, allowlist string, requireTerms bool) func(payee common.Address, id *storageterms.ID) error {
	t.Helper()
	policy, err := storageterms.New(allowlist, requireTerms)
	require.NoError(t, err)
	service, c := startSigningService(t, fixedSigner(t), server.WithStorageTermsPolicy(policy))
	return func(payee common.Address, id *storageterms.ID) error {
		if id == nil {
			_, err := c.SignCreateDataSet(t.Context(), service, dataSet, payee, metadata, nil)
			return err
		}
		_, err := c.SignCreateDataSetWithStorageTerms(t.Context(), service, dataSet, payee, metadata, *id, nil)
		return err
	}
}

func TestStorageTermsAllowlist(t *testing.T) {
	create := startWithPolicy(t,
		listedPayee.Hex()+"="+common.Hash(termsA).Hex()+";default="+common.Hash(termsDefault).Hex(),
		false)

	// A listed provider signs with its own ID and no other, the default included.
	require.NoError(t, create(listedPayee, &termsA))
	for _, id := range []storageterms.ID{termsB, termsDefault} {
		err := create(listedPayee, &id)
		require.ErrorContains(t, err, "storage terms ID "+common.Hash(id).Hex()+" is not allowed for provider with payee "+listedPayee.Hex())
	}

	// A provider with no entry gets the default and nothing else.
	require.NoError(t, create(unlistedPayee, &termsDefault))
	err := create(unlistedPayee, &termsA)
	require.ErrorContains(t, err, "storage terms ID "+common.Hash(termsA).Hex()+" is not allowed for provider with payee "+unlistedPayee.Hex())

	// A create without an ID selects the contract's zero record, which is not
	// among this provider's IDs.
	err = create(listedPayee, nil)
	require.ErrorContains(t, err, "provider with payee "+listedPayee.Hex()+" sent no storage terms ID, which selects the legacy record")
}

func TestStorageTermsAllowlistWithoutDefaultRefusesUnlistedProvider(t *testing.T) {
	create := startWithPolicy(t, listedPayee.Hex()+"="+common.Hash(termsA).Hex(), false)

	err := create(unlistedPayee, &termsA)
	require.ErrorContains(t, err, "is not allowed for provider with payee "+unlistedPayee.Hex())
}

func TestRequireStorageTermsRefusesLegacyCreate(t *testing.T) {
	create := startWithPolicy(t, "", true)

	err := create(listedPayee, nil)
	require.ErrorContains(t, err, "provider with payee "+listedPayee.Hex()+" sent no storage terms ID")
	// With no allowlist, any terms ID still signs.
	require.NoError(t, create(listedPayee, &termsB))
}
