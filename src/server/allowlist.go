package server

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// AllowlistEntry is one normalized trusted IP range and its source metadata.
type AllowlistEntry struct {
	CIDR        string
	Description string
	AddedAt     time.Time
	AddedBy     string
}

type allowlistTrieNode struct {
	children [2]*allowlistTrieNode
	entry    *AllowlistEntry
}

// AllowlistLookup matches addresses against a longest-prefix trie.
type AllowlistLookup struct {
	mu    sync.RWMutex
	v4    *allowlistTrieNode
	v6    *allowlistTrieNode
	count int
}

// NewAllowlistLookup creates an empty address lookup.
func NewAllowlistLookup() *AllowlistLookup {
	return &AllowlistLookup{}
}

// Load atomically replaces the lookup with the provided normalized entries.
func (lookup *AllowlistLookup) Load(entries []AllowlistEntry) error {
	v4 := &allowlistTrieNode{}
	v6 := &allowlistTrieNode{}
	count := 0
	seen := make(map[string]struct{}, len(entries))
	for _, item := range entries {
		prefix, err := allowlistPrefix(item.CIDR)
		if err != nil {
			return err
		}
		item.CIDR = prefix.String()
		if _, exists := seen[item.CIDR]; !exists {
			seen[item.CIDR] = struct{}{}
			count++
		}
		root := v6
		if prefix.Addr().Is4() {
			root = v4
		}
		address := prefix.Addr().AsSlice()
		node := root
		for bitIndex := 0; bitIndex < prefix.Bits(); bitIndex++ {
			bit := (address[bitIndex/8] >> (7 - uint(bitIndex%8))) & 1
			if node.children[bit] == nil {
				node.children[bit] = &allowlistTrieNode{}
			}
			node = node.children[bit]
		}
		entry := item
		node.entry = &entry
	}
	lookup.mu.Lock()
	lookup.v4, lookup.v6, lookup.count = v4, v6, count
	lookup.mu.Unlock()
	return nil
}

// Contains reports whether any configured prefix contains address.
func (lookup *AllowlistLookup) Contains(address netip.Addr) bool {
	_, found := lookup.Match(address)
	return found
}

// Match returns the most specific configured prefix containing address.
func (lookup *AllowlistLookup) Match(address netip.Addr) (*AllowlistEntry, bool) {
	if !address.IsValid() {
		return nil, false
	}
	address = address.Unmap()
	lookup.mu.RLock()
	root := lookup.v6
	if address.Is4() {
		root = lookup.v4
	}
	node := root
	var matched *AllowlistEntry
	if node != nil && node.entry != nil {
		matched = node.entry
	}
	bytes := address.AsSlice()
	for bitIndex := 0; node != nil && bitIndex < len(bytes)*8; bitIndex++ {
		bit := (bytes[bitIndex/8] >> (7 - uint(bitIndex%8))) & 1
		node = node.children[bit]
		if node != nil && node.entry != nil {
			matched = node.entry
		}
	}
	if matched == nil {
		lookup.mu.RUnlock()
		return nil, false
	}
	copy := *matched
	lookup.mu.RUnlock()
	return &copy, true
}

// Count returns the number of loaded entries.
func (lookup *AllowlistLookup) Count() int {
	lookup.mu.RLock()
	defer lookup.mu.RUnlock()
	return lookup.count
}

func allowlistPrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		bits := 128
		if address.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(address, bits), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	prefix = prefix.Masked()
	if prefix.Addr().Is4In6() {
		bits := prefix.Bits() - 96
		if bits < 0 {
			return netip.Prefix{}, errors.New("invalid IPv4-mapped allowlist prefix")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits).Masked()
	}
	minimum := 8
	if prefix.Addr().Is6() {
		minimum = 16
	}
	if prefix.Bits() < minimum {
		return netip.Prefix{}, errors.New("allowlist prefix is too broad")
	}
	return prefix, nil
}
