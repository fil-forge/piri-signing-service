package storageterms_test

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	"github.com/fil-forge/piri-signing-service/pkg/storageterms"
)

const (
	payee = "0x1111111111111111111111111111111111111111"
	id    = "0x00000000000000000000000000000000000000000000000000000000000000a1"
)

func TestStorageTermsAllowlistRefusesMalformedConfig(t *testing.T) {
	for _, allowlist := range []string{
		payee,                                     // no IDs
		"not-an-address=" + id,                    // bad payee
		payee + "=0xabcd",                         // short ID
		payee + "=" + id[2:],                      // no 0x
		"default=" + id + "," + id,                // two default IDs
		"default=" + id + ";default=" + id,        // default twice
		payee + "=" + id + ";" + payee + "=" + id, // payee twice
	} {
		_, err := storageterms.New(allowlist, false)
		require.Error(t, err, allowlist)
	}
}

func TestStorageTermsAllowlistReadsEntriesAcrossLines(t *testing.T) {
	policy, err := storageterms.New("\n  "+payee+"="+id+"\n  default="+id+"\n", false)
	require.NoError(t, err)

	termsID := storageterms.ID(common.HexToHash(id))
	other := common.HexToAddress("0x2222222222222222222222222222222222222222")
	require.NoError(t, policy.Check(other, &termsID), "the default on the second line applies to an unlisted payee")
}
