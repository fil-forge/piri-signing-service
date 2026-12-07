package storageterms_test

import (
	"testing"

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
	_, err := storageterms.New("\n  "+payee+"="+id+","+id+"\n  default="+id+"\n", false)
	require.NoError(t, err)
}
