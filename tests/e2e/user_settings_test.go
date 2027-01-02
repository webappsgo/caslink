//go:build e2e

package e2e

import (
	"testing"

	"github.com/chromedp/chromedp"
)

func TestTier1UserSettingsNativeFormsPersistAccountPrivacyAndAppearance(t *testing.T) {
	user := testUser(t)
	ctx, cancel := remoteBrowser(t, true)
	defer cancel()
	setBrowserSession(t, ctx, user)
	acceptBrowserConsent(t, ctx, "/users/settings")

	var currentURL string
	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/settings"),
		chromedp.WaitVisible(`#display_name`),
		chromedp.Clear(`#display_name`),
		chromedp.SendKeys(`#display_name`, "E2E Settings Name"),
		chromedp.SetValue(`#bio`, "Saved without JavaScript"),
		chromedp.Clear(`#location`),
		chromedp.SendKeys(`#location`, "Osaka"),
		chromedp.Clear(`#website`),
		chromedp.SendKeys(`#website`, "https://example.test/e2e-profile"),
		chromedp.Clear(`#timezone`),
		chromedp.SendKeys(`#timezone`, "Asia/Tokyo"),
		chromedp.Click(`section[aria-labelledby="display-preferences-title"] button[type="submit"]`),
		chromedp.WaitVisible(`.alert-success`),
		capture(chromedp.Location(), &currentURL),
	); err != nil {
		t.Fatalf("submit no-JS account settings form: %v", err)
	}
	if currentURL != baseURL(t)+"/users/settings?saved=1" {
		t.Fatalf("account settings form URL = %q, want saved redirect", currentURL)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(baseURL(t)+"/users/settings"), chromedp.WaitVisible(`#display_name`)); err != nil {
		t.Fatalf("reload saved account settings: %v", err)
	}
	for _, field := range []struct{ selector, want string }{{"#display_name", "E2E Settings Name"}, {"#bio", "Saved without JavaScript"}, {"#location", "Osaka"}, {"#website", "https://example.test/e2e-profile"}, {"#timezone", "Asia/Tokyo"}} {
		var got string
		if err := chromedp.Do(ctx, capture(chromedp.Value(field.selector), &got)); err != nil {
			t.Fatalf("read saved account setting %s: %v", field.selector, err)
		}
		if got != field.want {
			t.Errorf("saved account setting %s = %q, want %q", field.selector, got, field.want)
		}
	}

	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/settings/privacy"),
		chromedp.WaitVisible(`#profile-visibility`),
		chromedp.SetValue(`#profile-visibility`, "private"),
		chromedp.Click(`label.check input[type="checkbox"][name="show_email"]`),
		chromedp.Click(`label.check input[type="checkbox"][name="show_orgs"]`),
		chromedp.Click(`label.check input[type="checkbox"][name="org_visibility"]`),
		chromedp.Click(`form[action="/users/settings/privacy"] button[type="submit"]`),
		chromedp.WaitVisible(`.alert-success`),
	); err != nil {
		t.Fatalf("submit no-JS privacy settings form: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(baseURL(t)+"/users/settings/privacy"), chromedp.WaitVisible(`#profile-visibility`)); err != nil {
		t.Fatalf("reload saved privacy settings: %v", err)
	}
	var privacyState struct {
		Visibility    string `json:"visibility"`
		ShowEmail     bool   `json:"show_email"`
		ShowOrgs      bool   `json:"show_orgs"`
		OrgVisibility bool   `json:"org_visibility"`
	}
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[struct {
		Visibility    string `json:"visibility"`
		ShowEmail     bool   `json:"show_email"`
		ShowOrgs      bool   `json:"show_orgs"`
		OrgVisibility bool   `json:"org_visibility"`
	}](`({visibility:document.querySelector('#profile-visibility').value,show_email:document.querySelector('input[type="checkbox"][name="show_email"]').checked,show_orgs:document.querySelector('input[type="checkbox"][name="show_orgs"]').checked,org_visibility:document.querySelector('input[type="checkbox"][name="org_visibility"]').checked})`), &privacyState)); err != nil {
		t.Fatalf("read saved privacy settings: %v", err)
	}
	if privacyState.Visibility != "private" || !privacyState.ShowEmail || privacyState.ShowOrgs || privacyState.OrgVisibility {
		t.Errorf("saved privacy settings = %+v", privacyState)
	}

	if err := chromedp.Do(ctx,
		chromedp.Navigate(baseURL(t)+"/users/settings/appearance"),
		chromedp.WaitVisible(`#appearance-theme`),
		chromedp.SetValue(`#appearance-theme`, "light"),
		chromedp.SetValue(`#appearance-font-size`, "large"),
		chromedp.SetValue(`#appearance-date-format`, "YYYY-MM-DD"),
		chromedp.SetValue(`#appearance-time-format`, "24h"),
		chromedp.Click(`#appearance-reduce-motion`),
		chromedp.Click(`form[action="/users/settings/appearance"] button[type="submit"]`),
		chromedp.WaitVisible(`.alert-success`),
	); err != nil {
		t.Fatalf("submit no-JS appearance settings form: %v", err)
	}
	if err := chromedp.Do(ctx, chromedp.Navigate(baseURL(t)+"/users/settings/appearance"), chromedp.WaitVisible(`#appearance-theme`)); err != nil {
		t.Fatalf("reload saved appearance settings: %v", err)
	}
	for _, field := range []struct{ selector, want string }{{"#appearance-theme", "light"}, {"#appearance-font-size", "large"}, {"#appearance-date-format", "YYYY-MM-DD"}, {"#appearance-time-format", "24h"}} {
		var got string
		if err := chromedp.Do(ctx, capture(chromedp.Value(field.selector), &got)); err != nil {
			t.Fatalf("read saved appearance setting %s: %v", field.selector, err)
		}
		if got != field.want {
			t.Errorf("saved appearance setting %s = %q, want %q", field.selector, got, field.want)
		}
	}
	var reduceMotion bool
	if err := chromedp.Do(ctx, capture(chromedp.Evaluate[bool](`document.querySelector('#appearance-reduce-motion').checked`), &reduceMotion)); err != nil {
		t.Fatalf("read saved reduce-motion setting: %v", err)
	}
	if !reduceMotion {
		t.Error("saved reduce-motion setting is off")
	}
}
