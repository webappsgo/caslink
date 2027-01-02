package handler

import (
	"net/http"
	"net/url"
	"strings"

	appcrypto "github.com/webappsgo/caslink/src/common/crypto"
	"github.com/webappsgo/caslink/src/server/service"
)

const deliveryViewCookieName = "caslink_delivery"

func (h *AdminHandler) createDeliveryView(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, pagePath, value string) error {
	key, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return err
	}
	cookieValue, err := service.NewDeliveryViewService(h.store).Create(r.Context(), key, ownerType, ownerID, pagePath, value)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{
		Name: deliveryViewCookieName, Value: cookieValue, Path: pagePath,
		MaxAge: int(service.DeliveryViewTTL.Seconds()), HttpOnly: true,
		Secure:   !strings.HasSuffix(strings.ToLower((&url.URL{Host: r.Host}).Hostname()), ".i2p"),
		SameSite: http.SameSiteStrictMode,
	})
	return nil
}

func (h *AdminHandler) consumeDeliveryView(w http.ResponseWriter, r *http.Request, ownerType string, ownerID int64, pagePath string) (string, bool, error) {
	cookie, err := r.Cookie(deliveryViewCookieName)
	if err != nil {
		return "", false, nil
	}
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{
		Name: deliveryViewCookieName, Value: "", Path: pagePath,
		MaxAge: -1, HttpOnly: true,
		Secure:   !strings.HasSuffix(strings.ToLower((&url.URL{Host: r.Host}).Hostname()), ".i2p"),
		SameSite: http.SameSiteStrictMode,
	})
	key, err := appcrypto.DecodeKey(h.cfg.Server.Security.RuntimeEncryptionKey())
	if err != nil {
		return "", false, err
	}
	value, found, err := service.NewDeliveryViewService(h.store).Consume(r.Context(), key, cookie.Value, ownerType, ownerID, pagePath)
	return value, found, err
}
