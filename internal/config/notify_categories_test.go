package config

import (
	"strings"
	"testing"
)

func TestNotificationCategories(t *testing.T) {
	for _, env := range []string{"EXITWARD_AGENT_TOKEN", "EXITWARD_MCP_READ_TOKEN", "EXITWARD_ADMIN_TOKEN", "EXITWARD_GW_TOKEN"} {
		t.Setenv(env, "test-token-value-0123456789")
	}
	cfg, err := LoadServerConfig("../../configs/server.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	n := cfg.Notifications
	if len(n.Categories) != 0 || !n.DeliversCategory(AlertCategoryReview) || !n.DeliversCategory(AlertCategoryGatewayHealth) || !n.DeliversCategory("other") {
		t.Fatalf("default must deliver every category: %+v", n.Categories)
	}
	if n.AnyChannelEnabled() {
		t.Fatal("example config enables a channel")
	}
	n.Categories = []string{AlertCategoryGatewayHealth}
	if n.DeliversCategory(AlertCategoryReview) || !n.DeliversCategory(AlertCategoryGatewayHealth) || n.DeliversCategory("other") {
		t.Fatal("gateway_health filter")
	}
	cfg.Notifications.Categories = []string{"gateway_health", "reviews"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), `unknown category "reviews"`) {
		t.Fatalf("typo accepted: %v", err)
	}
	cfg.Notifications.Categories = []string{"gateway_health", "review"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []NotificationsConfig{
		{SMTP: SMTPConfig{Enabled: true, Host: "lynx.home.arpa", To: []string{"a@example.invalid"}}},
		{Webhooks: []WebhookConfig{{Enabled: true, URL: "https://hooks.example.invalid/x"}}},
	} {
		if !c.AnyChannelEnabled() {
			t.Fatalf("channel not detected: %+v", c)
		}
	}
	for _, c := range []NotificationsConfig{
		{SMTP: SMTPConfig{Enabled: true, Host: "", To: []string{"a@example.invalid"}}},
		{SMTP: SMTPConfig{Enabled: false, Host: "lynx.home.arpa", To: []string{"a@example.invalid"}}},
		{Webhooks: []WebhookConfig{{Enabled: true}, {Enabled: false, URL: "https://x.invalid"}}},
	} {
		if c.AnyChannelEnabled() {
			t.Fatalf("unusable channel counted: %+v", c)
		}
	}
}
