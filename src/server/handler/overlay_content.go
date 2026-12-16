package handler

import (
	"net/url"
	"strings"

	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// overlaySafeOperatorHTML keeps local links and media while preventing
// operator-authored content from sending an overlay visitor to the clearnet.
func overlaySafeOperatorHTML(fragment, overlayHost string) string {
	root := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	children, err := xhtml.ParseFragment(strings.NewReader(fragment), root)
	if err != nil {
		return ""
	}
	for _, child := range children {
		root.AppendChild(child)
	}
	stripExternalOverlayContent(root, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(overlayHost), ".")))
	var result strings.Builder
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if err := xhtml.Render(&result, child); err != nil {
			return ""
		}
	}
	return result.String()
}

func externalLinksAsText(fragment, currentHost string) string {
	root := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	children, err := xhtml.ParseFragment(strings.NewReader(fragment), root)
	if err != nil {
		return ""
	}
	for _, child := range children {
		root.AppendChild(child)
	}
	stripExternalLinks(root, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(currentHost), ".")))
	var result strings.Builder
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if err := xhtml.Render(&result, child); err != nil {
			return ""
		}
	}
	return result.String()
}

func stripExternalLinks(parent *xhtml.Node, currentHost string) {
	for child := parent.FirstChild; child != nil; {
		next := child.NextSibling
		if child.Type == xhtml.ElementNode && child.Data == "a" && hasExternalURL(child, "href", currentHost) {
			text := htmlNodeText(child)
			parent.InsertBefore(&xhtml.Node{Type: xhtml.TextNode, Data: text}, child)
			parent.RemoveChild(child)
			child = next
			continue
		}
		stripExternalLinks(child, currentHost)
		child = next
	}
}

func htmlNodeText(node *xhtml.Node) string {
	if node.Type == xhtml.TextNode {
		return node.Data
	}
	var text strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		text.WriteString(htmlNodeText(child))
	}
	return text.String()
}

func stripExternalOverlayContent(parent *xhtml.Node, overlayHost string) {
	for child := parent.FirstChild; child != nil; {
		next := child.NextSibling
		if child.Type == xhtml.ElementNode && child.Data == "img" && hasExternalURL(child, "src", overlayHost) {
			parent.RemoveChild(child)
			child = next
			continue
		}
		if child.Type == xhtml.ElementNode && child.Data == "a" && hasExternalURL(child, "href", overlayHost) {
			stripExternalOverlayContent(child, overlayHost)
			for nested := child.FirstChild; nested != nil; {
				nextNested := nested.NextSibling
				child.RemoveChild(nested)
				parent.InsertBefore(nested, child)
				nested = nextNested
			}
			parent.RemoveChild(child)
			child = next
			continue
		}
		stripExternalOverlayContent(child, overlayHost)
		child = next
	}
}

func hasExternalURL(node *xhtml.Node, attribute, overlayHost string) bool {
	for _, attr := range node.Attr {
		if attr.Key != attribute {
			continue
		}
		value := strings.TrimSpace(attr.Val)
		parsed, err := url.Parse(value)
		if err != nil {
			return true
		}
		if parsed.Host != "" {
			return !strings.EqualFold(strings.TrimSuffix(parsed.Hostname(), "."), overlayHost)
		}
		return parsed.IsAbs() || strings.HasPrefix(value, "//")
	}
	return false
}
