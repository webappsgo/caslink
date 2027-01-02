package handler

import (
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/webappsgo/caslink/src/common/i18n"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// conformAdminContent applies the shared admin page components to legacy
// handler fragments before they enter the common layout.
func conformAdminContent(content template.HTML, r *http.Request, title, flash, errMsg string) template.HTML {
	root := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	children, err := xhtml.ParseFragment(strings.NewReader(string(content)), root)
	if err != nil {
		return content
	}
	for _, child := range children {
		root.AppendChild(child)
	}

	var firstHeading *xhtml.Node
	walkHTMLNodes(root, func(node *xhtml.Node) {
		if node.Type != xhtml.ElementNode {
			return
		}
		if node.Data == "h1" && firstHeading == nil {
			firstHeading = node
		}
		if node.Data == "form" && strings.EqualFold(nodeAttr(node, "method"), "post") && !hasNamedInput(node, "csrf_token") {
			csrf := &xhtml.Node{Type: xhtml.ElementNode, Data: "input", DataAtom: atom.Input, Attr: []xhtml.Attribute{
				{Key: "type", Val: "hidden"}, {Key: "name", Val: "csrf_token"}, {Key: "value", Val: csrfTokenFromRequest(r)},
			}}
			node.InsertBefore(csrf, node.FirstChild)
		}
	})
	if firstHeading == nil {
		heading := &xhtml.Node{Type: xhtml.ElementNode, Data: "h1", DataAtom: atom.H1, Attr: []xhtml.Attribute{{Key: "class", Val: "page-title"}}, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: title}}
		heading.FirstChild.Parent = heading
		firstHeading = heading
		var breadcrumb *xhtml.Node
		for child := root.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode && child.Data == "nav" && hasClass(child, "breadcrumb") {
				breadcrumb = child
				break
			}
		}
		if breadcrumb == nil {
			root.InsertBefore(heading, root.FirstChild)
		} else if next := breadcrumb.NextSibling; next != nil {
			root.InsertBefore(heading, next)
		} else {
			root.AppendChild(heading)
		}
	} else {
		addClass(firstHeading, "page-title")
	}
	pageHeader := &xhtml.Node{Type: xhtml.ElementNode, Data: "header", DataAtom: atom.Header, Attr: []xhtml.Attribute{{Key: "class", Val: "page-header"}}}
	if firstHeading.Parent == root {
		for child := root.FirstChild; child != nil && child != firstHeading; {
			next := child.NextSibling
			root.RemoveChild(child)
			pageHeader.AppendChild(child)
			child = next
		}
		firstHeading.Parent.RemoveChild(firstHeading)
		pageHeader.AppendChild(firstHeading)
		root.InsertBefore(pageHeader, root.FirstChild)
	} else {
		firstHeading.Parent.RemoveChild(firstHeading)
		pageHeader.AppendChild(firstHeading)
		root.InsertBefore(pageHeader, root.FirstChild)
	}

	normalizeAdminCards(root, r)
	hasSectionCard := false
	walkHTMLNodes(root, func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && hasClass(node, "section-card") {
			hasSectionCard = true
		}
	})
	if !hasSectionCard && pageHeader.NextSibling != nil {
		card := &xhtml.Node{Type: xhtml.ElementNode, Data: "section", DataAtom: atom.Section, Attr: []xhtml.Attribute{{Key: "class", Val: "section-card"}, {Key: "aria-labelledby", Val: "admin-page-details"}}}
		heading := &xhtml.Node{Type: xhtml.ElementNode, Data: "h2", DataAtom: atom.H2, Attr: []xhtml.Attribute{{Key: "id", Val: "admin-page-details"}}, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: i18n.Tr(r, "common.details")}}
		heading.FirstChild.Parent = heading
		card.AppendChild(heading)
		for child := pageHeader.NextSibling; child != nil; {
			next := child.NextSibling
			root.RemoveChild(child)
			card.AppendChild(child)
			child = next
		}
		walkHTMLNodes(card, func(node *xhtml.Node) {
			if node.Type == xhtml.ElementNode && node.Data == "h2" && node != heading {
				node.Data, node.DataAtom = "h3", atom.H3
			}
		})
		root.AppendChild(card)
	}
	feedbackAnchor := pageHeader.NextSibling
	if flash != "" {
		root.InsertBefore(adminFeedbackCard("admin-flash-title", i18n.Tr(r, "common.status"), "alert-success", "status", "polite", flash), feedbackAnchor)
	}
	if errMsg != "" {
		root.InsertBefore(adminFeedbackCard("admin-error-title", i18n.Tr(r, "common.error"), "alert-error", "alert", "", errMsg), feedbackAnchor)
	}

	conformAdminLabels(root)
	conformAdminTables(root)

	var result strings.Builder
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if err := xhtml.Render(&result, child); err != nil {
			return content
		}
	}
	return template.HTML(result.String())
}

func applyAdminBreadcrumb(content template.HTML, breadcrumb []adminBreadcrumbItem, lang string) template.HTML {
	root := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	children, err := xhtml.ParseFragment(strings.NewReader(string(content)), root)
	if err != nil {
		return content
	}
	for _, child := range children {
		root.AppendChild(child)
	}
	var oldBreadcrumbs []*xhtml.Node
	var pageHeader *xhtml.Node
	walkHTMLNodes(root, func(node *xhtml.Node) {
		if node.Type != xhtml.ElementNode {
			return
		}
		if hasClass(node, "breadcrumb") {
			oldBreadcrumbs = append(oldBreadcrumbs, node)
		}
		if pageHeader == nil && node.Data == "header" && hasClass(node, "page-header") {
			pageHeader = node
		}
	})
	for _, old := range oldBreadcrumbs {
		if old.Parent != nil {
			old.Parent.RemoveChild(old)
		}
	}
	if pageHeader != nil && len(breadcrumb) > 0 {
		nav := &xhtml.Node{Type: xhtml.ElementNode, Data: "nav", DataAtom: atom.Nav, Attr: []xhtml.Attribute{
			{Key: "class", Val: "breadcrumb"}, {Key: "aria-label", Val: i18n.T(lang, "nav.breadcrumb")},
		}}
		for index, item := range breadcrumb {
			if index > 0 {
				nav.AppendChild(&xhtml.Node{Type: xhtml.TextNode, Data: " > "})
			}
			if item.URL != "" {
				link := &xhtml.Node{Type: xhtml.ElementNode, Data: "a", DataAtom: atom.A, Attr: []xhtml.Attribute{{Key: "href", Val: item.URL}}, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: item.Label}}
				link.FirstChild.Parent = link
				nav.AppendChild(link)
				continue
			}
			attrs := []xhtml.Attribute{}
			if index == len(breadcrumb)-1 {
				attrs = append(attrs, xhtml.Attribute{Key: "aria-current", Val: "page"})
			}
			label := &xhtml.Node{Type: xhtml.ElementNode, Data: "span", DataAtom: atom.Span, Attr: attrs, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: item.Label}}
			label.FirstChild.Parent = label
			nav.AppendChild(label)
		}
		var heading *xhtml.Node
		for child := pageHeader.FirstChild; child != nil; child = child.NextSibling {
			if child.Type == xhtml.ElementNode && child.Data == "h1" {
				heading = child
				break
			}
		}
		if heading == nil {
			pageHeader.AppendChild(nav)
		} else {
			pageHeader.InsertBefore(nav, heading)
		}
	}
	var result strings.Builder
	for child := root.FirstChild; child != nil; child = child.NextSibling {
		if err := xhtml.Render(&result, child); err != nil {
			return content
		}
	}
	return template.HTML(result.String())
}

func adminFeedbackCard(headingID, headingText, alertClass, role, live, message string) *xhtml.Node {
	card := &xhtml.Node{Type: xhtml.ElementNode, Data: "section", DataAtom: atom.Section, Attr: []xhtml.Attribute{
		{Key: "class", Val: "section-card"},
		{Key: "aria-labelledby", Val: headingID},
	}}
	heading := &xhtml.Node{Type: xhtml.ElementNode, Data: "h2", DataAtom: atom.H2, Attr: []xhtml.Attribute{{Key: "id", Val: headingID}}, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: headingText}}
	heading.FirstChild.Parent = heading
	card.AppendChild(heading)
	alertAttrs := []xhtml.Attribute{{Key: "class", Val: "alert " + alertClass}, {Key: "role", Val: role}}
	if live != "" {
		alertAttrs = append(alertAttrs, xhtml.Attribute{Key: "aria-live", Val: live})
	}
	alert := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div, Attr: alertAttrs, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: message}}
	alert.FirstChild.Parent = alert
	card.AppendChild(alert)
	return card
}

func normalizeAdminCards(root *xhtml.Node, r *http.Request) {
	var cards []*xhtml.Node
	walkHTMLNodes(root, func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && (hasClass(node, "card") || hasClass(node, "section-card")) {
			cards = append(cards, node)
		}
	})
	for index, card := range cards {
		if hasClass(card, "card") {
			removeClass(card, "card")
			addClass(card, "section-card")
		}
		if card.Data == "div" || card.Data == "section" {
			card.Data, card.DataAtom = "section", atom.Section
		} else if card.Data == "form" {
			wrapper := &xhtml.Node{Type: xhtml.ElementNode, Data: "section", DataAtom: atom.Section, Attr: []xhtml.Attribute{{Key: "class", Val: "section-card"}}}
			parent := card.Parent
			if parent == nil {
				continue
			}
			parent.InsertBefore(wrapper, card)
			if heading := firstCardHeading(card); heading != nil {
				heading.Parent.RemoveChild(heading)
				wrapper.AppendChild(heading)
			}
			parent.RemoveChild(card)
			wrapper.AppendChild(card)
			removeClass(card, "section-card")
			card = wrapper
		}

		headings := adminCardHeadings(card)
		if len(headings) == 0 {
			heading := &xhtml.Node{Type: xhtml.ElementNode, Data: "h2", DataAtom: atom.H2, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: i18n.Tr(r, "common.details")}}
			heading.FirstChild.Parent = heading
			card.InsertBefore(heading, card.FirstChild)
			headings = append(headings, heading)
		}
		headingID := nodeAttr(headings[0], "id")
		if headingID == "" {
			headingID = fmt.Sprintf("admin-card-heading-%d", index+1)
			setNodeAttr(headings[0], "id", headingID)
		}
		setNodeAttr(card, "aria-labelledby", headingID)
		removeNodeAttr(card, "aria-label")
		for _, heading := range headings[1:] {
			heading.Data, heading.DataAtom = "h3", atom.H3
		}
	}
}

func firstCardHeading(card *xhtml.Node) *xhtml.Node {
	headings := adminCardHeadings(card)
	if len(headings) == 0 {
		return nil
	}
	return headings[0]
}

func adminCardHeadings(card *xhtml.Node) []*xhtml.Node {
	var headings []*xhtml.Node
	var walk func(*xhtml.Node)
	walk = func(node *xhtml.Node) {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if child.Type != xhtml.ElementNode {
				continue
			}
			if hasClass(child, "card") || hasClass(child, "section-card") {
				continue
			}
			if child.Data == "h2" {
				headings = append(headings, child)
				continue
			}
			walk(child)
		}
	}
	walk(card)
	return headings
}

func hasClass(node *xhtml.Node, class string) bool {
	for _, existing := range strings.Fields(nodeAttr(node, "class")) {
		if existing == class {
			return true
		}
	}
	return false
}

func conformAdminLabels(root *xhtml.Node) {
	var labels, controls []*xhtml.Node
	walkHTMLNodes(root, func(node *xhtml.Node) {
		if node.Type != xhtml.ElementNode {
			return
		}
		if node.Data == "label" {
			labels = append(labels, node)
		}
		if node.Data == "input" {
			typ := strings.ToLower(nodeAttr(node, "type"))
			if typ != "hidden" && typ != "submit" && typ != "button" && typ != "reset" && typ != "image" {
				controls = append(controls, node)
			}
		}
		if node.Data == "select" || node.Data == "textarea" {
			controls = append(controls, node)
		}
	})
	for _, label := range labels {
		if nodeAttr(label, "for") != "" || containsFormControl(label) {
			continue
		}
		control := nextFormControl(label)
		if control == nil {
			continue
		}
		id := nodeAttr(control, "id")
		if id == "" {
			id = nodeAttr(control, "name")
			if id == "" {
				continue
			}
			setNodeAttr(control, "id", id)
		}
		setNodeAttr(label, "for", id)
	}
	for _, control := range controls {
		if hasAssociatedLabel(control, labels) || hasAttr(control, "aria-label") || hasAttr(control, "aria-labelledby") {
			continue
		}
		id := nodeAttr(control, "id")
		if id == "" {
			id = nodeAttr(control, "name")
			if id == "" {
				continue
			}
			setNodeAttr(control, "id", id)
		}
		labelText := humanizeFieldName(nodeAttr(control, "name"))
		if labelText == "" {
			labelText = humanizeFieldName(id)
		}
		label := &xhtml.Node{Type: xhtml.ElementNode, Data: "label", DataAtom: atom.Label, Attr: []xhtml.Attribute{{Key: "for", Val: id}}, FirstChild: &xhtml.Node{Type: xhtml.TextNode, Data: labelText}}
		label.FirstChild.Parent = label
		control.Parent.InsertBefore(label, control)
		labels = append(labels, label)
	}
}

func conformAdminTables(root *xhtml.Node) {
	var tables []*xhtml.Node
	walkHTMLNodes(root, func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "table" {
			tables = append(tables, node)
		}
	})
	for _, table := range tables {
		if !containsElement(table, "thead") {
			var firstRow *xhtml.Node
			for child := table.FirstChild; child != nil; child = child.NextSibling {
				if child.Type == xhtml.ElementNode && child.Data == "tr" {
					firstRow = child
					break
				}
			}
			if firstRow != nil {
				thead := &xhtml.Node{Type: xhtml.ElementNode, Data: "thead", DataAtom: atom.Thead}
				table.InsertBefore(thead, firstRow)
				table.RemoveChild(firstRow)
				thead.AppendChild(firstRow)
				for cell := firstRow.FirstChild; cell != nil; cell = cell.NextSibling {
					if cell.Type == xhtml.ElementNode && cell.Data == "td" {
						cell.Data, cell.DataAtom = "th", atom.Th
					}
					if cell.Type == xhtml.ElementNode && cell.Data == "th" {
						setNodeAttr(cell, "scope", "col")
					}
				}
			}
		}
		if !hasAncestorClass(table, "table-wrapper") {
			wrapper := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div, Attr: []xhtml.Attribute{{Key: "class", Val: "table-wrapper"}}}
			parent := table.Parent
			parent.InsertBefore(wrapper, table)
			parent.RemoveChild(table)
			wrapper.AppendChild(table)
		}
	}
	walkHTMLNodes(root, func(node *xhtml.Node) {
		if node.Type != xhtml.ElementNode || node.Data != "div" || nodeAttr(node, "tabindex") != "" {
			return
		}
		for _, class := range strings.Fields(nodeAttr(node, "class")) {
			if class == "table-wrapper" {
				setNodeAttr(node, "tabindex", "0")
				return
			}
		}
	})
}

func walkHTMLNodes(node *xhtml.Node, visit func(*xhtml.Node)) {
	visit(node)
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		walkHTMLNodes(child, visit)
	}
}

func containsFormControl(node *xhtml.Node) bool {
	found := false
	walkHTMLNodes(node, func(child *xhtml.Node) {
		if child != node && child.Type == xhtml.ElementNode && (child.Data == "input" || child.Data == "select" || child.Data == "textarea") {
			found = true
		}
	})
	return found
}

func nextFormControl(label *xhtml.Node) *xhtml.Node {
	for node := label.NextSibling; node != nil; node = node.NextSibling {
		if node.Type == xhtml.TextNode && strings.TrimSpace(node.Data) == "" {
			continue
		}
		if node.Type == xhtml.ElementNode && (node.Data == "input" || node.Data == "select" || node.Data == "textarea") {
			return node
		}
		return nil
	}
	return nil
}

func hasAssociatedLabel(control *xhtml.Node, labels []*xhtml.Node) bool {
	for _, label := range labels {
		if nodeAttr(control, "id") != "" && nodeAttr(label, "for") == nodeAttr(control, "id") || isDescendantOf(control, label) {
			return true
		}
	}
	return false
}

func isDescendantOf(node, ancestor *xhtml.Node) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent == ancestor {
			return true
		}
	}
	return false
}

func containsElement(node *xhtml.Node, name string) bool {
	found := false
	walkHTMLNodes(node, func(child *xhtml.Node) {
		if child != node && child.Type == xhtml.ElementNode && child.Data == name {
			found = true
		}
	})
	return found
}

func nodeAttr(node *xhtml.Node, key string) string {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, key) {
			return attr.Val
		}
	}
	return ""
}

func setNodeAttr(node *xhtml.Node, key, value string) {
	for i := range node.Attr {
		if strings.EqualFold(node.Attr[i].Key, key) {
			node.Attr[i].Val = value
			return
		}
	}
	node.Attr = append(node.Attr, xhtml.Attribute{Key: key, Val: value})
}

func removeNodeAttr(node *xhtml.Node, key string) {
	attrs := node.Attr[:0]
	for _, attr := range node.Attr {
		if !strings.EqualFold(attr.Key, key) {
			attrs = append(attrs, attr)
		}
	}
	node.Attr = attrs
}

func removeClass(node *xhtml.Node, class string) {
	classes := strings.Fields(nodeAttr(node, "class"))
	remaining := classes[:0]
	for _, existing := range classes {
		if existing != class {
			remaining = append(remaining, existing)
		}
	}
	value := strings.Join(remaining, " ")
	if value == "" {
		removeNodeAttr(node, "class")
		return
	}
	setNodeAttr(node, "class", value)
}

func addClass(node *xhtml.Node, class string) {
	classes := strings.Fields(nodeAttr(node, "class"))
	for _, existing := range classes {
		if existing == class {
			return
		}
	}
	setNodeAttr(node, "class", strings.Join(append(classes, class), " "))
}

func hasAttr(node *xhtml.Node, key string) bool {
	for _, attr := range node.Attr {
		if strings.EqualFold(attr.Key, key) {
			return true
		}
	}
	return false
}

func hasNamedInput(node *xhtml.Node, name string) bool {
	found := false
	walkHTMLNodes(node, func(child *xhtml.Node) {
		if child != node && child.Type == xhtml.ElementNode && child.Data == "input" && nodeAttr(child, "name") == name {
			found = true
		}
	})
	return found
}

func hasAncestorClass(node *xhtml.Node, class string) bool {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == xhtml.ElementNode {
			for _, existing := range strings.Fields(nodeAttr(parent, "class")) {
				if existing == class {
					return true
				}
			}
		}
	}
	return false
}

func humanizeFieldName(name string) string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' })
	for i, part := range parts {
		parts[i] = strings.ToLower(part)
		if len(parts[i]) > 0 {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ")
}
