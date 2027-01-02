package routecontract

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// PageMetadata describes a rendered page independently from its actions.
type PageMetadata struct {
	Method      string
	Path        string
	Title       string
	Summary     string
	Navigation  string
	Section     string
	Order       int
	Exclude     bool
	MountedWhen string
}

// PageRegistry stores rendered-page metadata and composes child registries.
type PageRegistry struct {
	mu                sync.RWMutex
	pages             map[string]PageMetadata
	children          []*PageRegistry
	conditionResolver func() map[string]bool
}

// SetConditionResolver refreshes conditional page visibility from live config.
func (registry *PageRegistry) SetConditionResolver(resolve func() map[string]bool) {
	if registry == nil {
		return
	}
	registry.mu.Lock()
	registry.conditionResolver = resolve
	registry.mu.Unlock()
}

var pageRegistryComposeMu sync.Mutex

// NewPageRegistry creates an empty page registry.
func NewPageRegistry() *PageRegistry {
	return &PageRegistry{pages: make(map[string]PageMetadata)}
}

// Add registers a rendered page. Action routes belong only in the RouteRegistry.
func (registry *PageRegistry) Add(page PageMetadata) error {
	if registry == nil {
		return errors.New("page registry is required")
	}
	page.Method = strings.ToUpper(strings.TrimSpace(page.Method))
	page.Path = strings.TrimSpace(page.Path)
	if page.Method != "GET" && page.Method != "HEAD" {
		return fmt.Errorf("page method %q must be GET or HEAD", page.Method)
	}
	if page.Path == "" || !strings.HasPrefix(page.Path, "/") {
		return fmt.Errorf("page path %q must start with /", page.Path)
	}
	pageRegistryComposeMu.Lock()
	defer pageRegistryComposeMu.Unlock()
	key := page.Method + " " + page.Path
	registry.mu.Lock()
	if registry.pages == nil {
		registry.pages = make(map[string]PageMetadata)
	}
	if _, exists := registry.pages[key]; exists {
		registry.mu.Unlock()
		return fmt.Errorf("page %s is already registered", key)
	}
	registry.pages[key] = page
	registry.mu.Unlock()
	return nil
}

// Compose adds child registries whose pages appear in the global registry.
func (registry *PageRegistry) Compose(children ...*PageRegistry) error {
	if registry == nil {
		return errors.New("page registry is required")
	}
	pageRegistryComposeMu.Lock()
	defer pageRegistryComposeMu.Unlock()
	seen := make(map[*PageRegistry]struct{})
	registered := make(map[string]struct{})
	if err := collectPageRegistry(registry, seen, registered); err != nil {
		return err
	}
	for _, child := range children {
		if err := collectPageRegistry(child, seen, registered); err != nil {
			return err
		}
	}
	registry.mu.Lock()
	registry.children = append(registry.children, children...)
	registry.mu.Unlock()
	return nil
}

func collectPageRegistry(registry *PageRegistry, seen map[*PageRegistry]struct{}, registered map[string]struct{}) error {
	if registry == nil {
		return errors.New("child page registry is required")
	}
	if _, exists := seen[registry]; exists {
		return errors.New("page registries cannot be repeated or cyclic")
	}
	seen[registry] = struct{}{}
	registry.mu.RLock()
	pages := make([]PageMetadata, 0, len(registry.pages))
	for _, page := range registry.pages {
		pages = append(pages, page)
	}
	children := append([]*PageRegistry(nil), registry.children...)
	registry.mu.RUnlock()
	for _, page := range pages {
		key := page.Method + " " + page.Path
		if _, exists := registered[key]; exists {
			return fmt.Errorf("page %s is already registered", key)
		}
		registered[key] = struct{}{}
	}
	for _, child := range children {
		if err := collectPageRegistry(child, seen, registered); err != nil {
			return err
		}
	}
	return nil
}

// Pages returns this registry's pages and all composed child pages.
func (registry *PageRegistry) Pages() []PageMetadata {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	pages := make([]PageMetadata, 0, len(registry.pages))
	for _, page := range registry.pages {
		pages = append(pages, page)
	}
	children := append([]*PageRegistry(nil), registry.children...)
	resolve := registry.conditionResolver
	registry.mu.RUnlock()
	if resolve != nil {
		conditions := resolve()
		filtered := pages[:0]
		for _, page := range pages {
			if page.MountedWhen == "" || conditions[page.MountedWhen] {
				filtered = append(filtered, page)
			}
		}
		pages = filtered
	}
	for _, child := range children {
		pages = append(pages, child.Pages()...)
	}
	sort.Slice(pages, func(i, j int) bool {
		if pages[i].Navigation == pages[j].Navigation && pages[i].Section == pages[j].Section && pages[i].Order != pages[j].Order {
			return pages[i].Order < pages[j].Order
		}
		if pages[i].Path == pages[j].Path {
			return pages[i].Method < pages[j].Method
		}
		return pages[i].Path < pages[j].Path
	})
	return pages
}

// Routes returns rendered page routes for route conformance checks.
func (registry *PageRegistry) Routes() []Route {
	pages := registry.Pages()
	routes := make([]Route, 0, len(pages))
	for _, page := range pages {
		routes = append(routes, Route{
			Method:      page.Method,
			Path:        page.Path,
			Class:       Page,
			Summary:     page.Summary,
			MountedWhen: page.MountedWhen,
		})
	}
	return routes
}
