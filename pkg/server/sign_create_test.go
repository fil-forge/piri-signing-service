package server_test

import (
	"bytes"
	"encoding/hex"
	"io"
	"math/big"
	"net/http/httptest"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/fil-forge/filecoin-services/go/eip712"
	"github.com/fil-forge/libforge/commands/pdp/sign"
	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/execution"
	"github.com/fil-forge/ucantone/multikey"
	"github.com/fil-forge/ucantone/testutil"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/stretchr/testify/require"
	cbg "github.com/whyrusleeping/cbor-gen"

	"github.com/fil-forge/piri-signing-service/pkg/client"
	"github.com/fil-forge/piri-signing-service/pkg/server"
	"github.com/fil-forge/piri-signing-service/pkg/signer"
)

var (
	chainID  = big.NewInt(314159)
	proxy    = common.HexToAddress("0x55325AB46CDAB0FbDef559c810cd6bc95cBFEfFd")
	payee    = common.HexToAddress("0x742d35Cc6634C0532925a3b844Bc9e7595f0bEb0")
	dataSet  = big.NewInt(987654321)
	metadata = []eip712.MetadataEntry{{Key: "source", Value: "forge"}, {Key: "withIPFSIndexing", Value: ""}}
)

// fixedSigner signs with a fixed key, so its signatures are deterministic.
func fixedSigner(t *testing.T) *signer.Signer {
	t.Helper()
	key, err := crypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
	require.NoError(t, err)
	return signer.NewSigner(key, chainID, proxy)
}

// startSigningService runs the signing service's UCAN server over HTTP and
// returns its identity and a client for it. The service issues its own
// invocations, which needs no delegation.
func startSigningService(t *testing.T, s *signer.Signer, opts ...server.Option) (identity.Identity, *client.Client) {
	t.Helper()
	serviceDID, err := did.Parse("did:web:signer.test")
	require.NoError(t, err)
	service := identity.Identity{Issuer: multikey.NewIssuer(serviceDID, testutil.RandomMultikeySigner(t))}

	handler, err := server.New(service, s, opts...)
	require.NoError(t, err)
	httpServer := httptest.NewServer(handler)
	t.Cleanup(httpServer.Close)

	c, err := client.New(service.DID(), httpServer.URL)
	require.NoError(t, err)
	return service, c
}

func TestSignCreateDataSetWithoutTermsIDIsUnchanged(t *testing.T) {
	// Signature produced for these inputs before storage terms existed.
	const want = "79cc44a8ea67205b05f28616c8e2af96c83ff29694082cff555f9483608c74aa724fb30660b40dd94b8ec31e923556a715423525759e4f145b1cffced1af1c3b1b"

	service, c := startSigningService(t, fixedSigner(t))
	sig, err := c.SignCreateDataSet(t.Context(), service, dataSet, payee, metadata, nil)
	require.NoError(t, err)
	require.Equal(t, want, hex.EncodeToString(sig.Signature))
}

func TestSignCreateDataSetWithStorageTerms(t *testing.T) {
	ids := map[string]string{
		"non-zero":          "e083a1b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6b8e",
		"all zero":          "0000000000000000000000000000000000000000000000000000000000000000",
		"leading zero byte": "0046f3d493c4c4978709079c8cf2494f691780c47f2e53d922b277d6d3aac587",
	}
	s := fixedSigner(t)
	service, c := startSigningService(t, s)

	for name, idHex := range ids {
		t.Run(name, func(t *testing.T) {
			var id [32]byte
			copy(id[:], common.FromHex(idHex))

			sig, err := c.SignCreateDataSetWithStorageTerms(t.Context(), service, dataSet, payee, metadata, id, nil)
			require.NoError(t, err)

			want, err := eip712.GetCreateDataSetWithStorageTermsHash(eip712.GetDomain(chainID, proxy), dataSet, payee, metadata, id)
			require.NoError(t, err)
			require.Equal(t, want, sig.SignedData)

			rsv := append([]byte{}, sig.Signature...)
			rsv[64] -= 27
			pub, err := crypto.SigToPub(want, rsv)
			require.NoError(t, err)
			require.Equal(t, s.GetAddress(), crypto.PubkeyToAddress(*pub))
			require.Equal(t, s.GetAddress(), sig.Signer)
		})
	}
}

func TestSignCreateDataSetRefusesWrongLengthTermsID(t *testing.T) {
	service, c := startSigningService(t, fixedSigner(t))

	for _, n := range []int{31, 33, 32} {
		inv, err := invocation.Invoke(service, service.DID(), sign.DataSetCreate.Command, argsWithTermsIDBytes(t, n))
		require.NoError(t, err)
		resp, err := c.HTTP.Execute(execution.NewRequest(t.Context(), inv))
		require.NoError(t, err)

		_, err = sign.DataSetCreate.Unpack(resp.Receipt())
		if n == 32 {
			require.NoError(t, err)
			continue
		}
		require.ErrorContains(t, err, "storage terms ID: expected 32 bytes", "length %d", n)
	}
}

// argsWithTermsIDBytes encodes dataset/create arguments whose storageTermsId
// is a byte string of length n, which the typed arguments cannot express.
func argsWithTermsIDBytes(t *testing.T, n int) cbg.CBORMarshaler {
	t.Helper()
	var b bytes.Buffer
	args := &sign.DataSetCreateArguments{DataSet: dataSet, Payee: payee.Bytes()}
	require.NoError(t, args.MarshalCBOR(&b))
	enc := b.Bytes()
	require.Equal(t, byte(0xa3), enc[0], "expected a map of 3 entries")
	enc[0] = 0xa4

	cw := cbg.NewCborWriter(&b)
	require.NoError(t, cw.WriteMajorTypeHeader(cbg.MajTextString, uint64(len("storageTermsId"))))
	_, err := cw.WriteString("storageTermsId")
	require.NoError(t, err)
	require.NoError(t, cw.WriteMajorTypeHeader(cbg.MajByteString, uint64(n)))
	_, err = cw.Write(make([]byte, n))
	require.NoError(t, err)
	return rawCBOR(b.Bytes())
}

type rawCBOR []byte

func (r rawCBOR) MarshalCBOR(w io.Writer) error {
	_, err := w.Write(r)
	return err
}
