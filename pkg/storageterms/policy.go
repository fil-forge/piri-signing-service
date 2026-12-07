// Package storageterms decides which storage terms IDs the signing service
// signs data set creates for.
//
// A provider is identified by the payee address in the create request. The
// FilecoinWarmStorageService contract checks a create signature against the
// registry payee of the provider whose worker submits the create, so a
// signature made for one payee is usable only by providers registered with
// that payee, and the data set's payments go to that payee. Any registrant
// can name any payee, so providers that share a payee share its entry.
//
// A create without a terms ID selects the contract's legacy terms record, the
// zero ID, which the contract cannot disable. The allowlist therefore checks
// such a create as a request for the zero ID: a provider gets a legacy create
// signed only when the zero ID is among the IDs it may use. requireTerms
// refuses every create without an ID, whatever the allowlist says.
package storageterms

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/fil-forge/ucantone/errors"
)

const (
	// NotAllowedErrorName is the receipt failure name for a terms ID outside
	// the provider's allowlist.
	NotAllowedErrorName = "StorageTermsNotAllowed"
	// RequiredErrorName is the receipt failure name for a create without a
	// terms ID when the service requires one.
	RequiredErrorName = "StorageTermsRequired"

	// DefaultKey names the default record in an allowlist.
	DefaultKey = "default"
)

// ID is a storage terms ID.
type ID = [32]byte

// Policy decides whether a data set create may be signed. The zero Policy
// signs every create, with or without a terms ID.
type Policy struct {
	providers   map[common.Address][]ID
	defaultID   *ID
	requireTerm bool
}

// New returns a Policy from an allowlist string. requireTerms refuses
// creates that carry no terms ID.
//
// The allowlist is a list of entries separated by semicolons or whitespace.
// Each entry is
//
//	<payee address>=<terms ID>[,<terms ID>...]
//
// or
//
//	default=<terms ID>
//
// which applies to every provider without an entry of its own. Terms IDs are
// 0x-prefixed 32-byte hex strings. An empty string configures no allowlist.
func New(allowlist string, requireTerms bool) (Policy, error) {
	p := Policy{requireTerm: requireTerms}
	entries := strings.FieldsFunc(allowlist, func(r rune) bool {
		return r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	for _, entry := range entries {
		key, list, ok := strings.Cut(entry, "=")
		if !ok {
			return Policy{}, fmt.Errorf("storage terms allowlist entry %q: expected <payee>=<terms ID>[,<terms ID>...] or default=<terms ID>", entry)
		}
		var ids []ID
		for _, field := range strings.Split(list, ",") {
			id, err := parseID(field)
			if err != nil {
				return Policy{}, fmt.Errorf("storage terms allowlist entry %q: %w", entry, err)
			}
			ids = append(ids, id)
		}
		if key == DefaultKey {
			if p.defaultID != nil {
				return Policy{}, fmt.Errorf("storage terms allowlist: default is set more than once")
			}
			if len(ids) != 1 {
				return Policy{}, fmt.Errorf("storage terms allowlist entry %q: the default is one terms ID", entry)
			}
			p.defaultID = &ids[0]
			continue
		}
		if !common.IsHexAddress(key) {
			return Policy{}, fmt.Errorf("storage terms allowlist entry %q: %q is not a payee address", entry, key)
		}
		payee := common.HexToAddress(key)
		if p.providers == nil {
			p.providers = map[common.Address][]ID{}
		}
		if _, dup := p.providers[payee]; dup {
			return Policy{}, fmt.Errorf("storage terms allowlist: payee %s is listed more than once", payee.Hex())
		}
		p.providers[payee] = ids
	}
	return p, nil
}

func parseID(s string) (ID, error) {
	var id ID
	hexDigits, ok := strings.CutPrefix(s, "0x")
	b, err := hex.DecodeString(hexDigits)
	if !ok || err != nil || len(b) != len(id) {
		return id, fmt.Errorf("terms ID %q: expected 0x and 64 hex digits", s)
	}
	copy(id[:], b)
	return id, nil
}

// Check returns nil when a create for payee with the given terms ID (nil for
// a create without one) may be signed. Otherwise it returns a named failure
// that names the provider's payee and the terms ID.
//
// With no allowlist configured, every terms ID is allowed. With one, a payee
// listed on its own may use only its own IDs, and any other payee may use
// only the default, if there is one. A create without an ID counts as a
// request for the zero ID.
func (p Policy) Check(payee common.Address, id *ID) error {
	if id == nil && p.requireTerm {
		return errors.New(RequiredErrorName,
			"provider with payee %s sent no storage terms ID, and this service signs data set creates only with one",
			payee.Hex())
	}
	if p.providers == nil && p.defaultID == nil {
		return nil
	}
	legacy := id == nil
	if legacy {
		// The contract gives a create without an ID the zero record.
		id = &ID{}
	}
	allowed, ok := p.providers[payee]
	if !ok && p.defaultID != nil {
		allowed = []ID{*p.defaultID}
	}
	for _, a := range allowed {
		if a == *id {
			return nil
		}
	}
	if legacy {
		return errors.New(NotAllowedErrorName,
			"provider with payee %s sent no storage terms ID, which selects the legacy record %s, and that record is not allowed for it",
			payee.Hex(), common.Hash(*id).Hex())
	}
	return errors.New(NotAllowedErrorName,
		"storage terms ID %s is not allowed for provider with payee %s",
		common.Hash(*id).Hex(), payee.Hex())
}
