package app

import (
	"testing"
	"time"

	relay "github.com/FrankoonG/hy2scale/core/node"
)

func TestReviewPortalOrderAppliesPackageOnce(t *testing.T) {
	expiry := time.Now().AddDate(0, 0, 5).Format("2006-01-02")
	user := UserConfig{ID: "user-1", Username: "alice", TrafficLimit: 2 << 30, ExpiryDate: expiry}
	order := PortalOrder{
		ID: "order-1", UserID: user.ID, Status: "pending",
		TrafficBytes: 3 << 30, DurationDays: 14,
	}

	func TestReviewPortalOrderAppliesUnlimitedLimitsAndBandwidth(t *testing.T) {
		user := UserConfig{ID: "user-1", Username: "alice", TrafficLimit: 5 << 30, ExpiryDate: "2030-01-01"}
		order := PortalOrder{
			ID: "order-unlimited", UserID: user.ID, Status: "pending",
			TrafficUnlimited: true, DurationUnlimited: true,
			BandwidthMode: "limited", RateUp: 250_000, RateDown: 500_000,
		}
		a := &App{
			store:    NewConfigStore(Config{Users: []UserConfig{user}, PortalOrders: []PortalOrder{order}}, ""),
			node:     relay.NewNode("node-1", false),
			Sessions: NewSessionManager(),
		}

		if err := a.ReviewPortalOrder(order.ID, "approved"); err != nil {
			t.Fatal(err)
		}
		got := a.store.Get().Users[0]
		if got.TrafficLimit != 0 || got.ExpiryDate != "" {
			t.Fatalf("unlimited package left limits at traffic=%d expiry=%q", got.TrafficLimit, got.ExpiryDate)
		}
		if got.RateUp != order.RateUp || got.RateDown != order.RateDown {
			t.Fatalf("bandwidth limits = %d/%d, want %d/%d", got.RateUp, got.RateDown, order.RateUp, order.RateDown)
		}
	}

	func TestDeletePortalOrderHistory(t *testing.T) {
		a := &App{
			store: NewConfigStore(Config{PortalOrders: []PortalOrder{
				{ID: "one"}, {ID: "two"},
			}}, ""),
		}
		if err := a.DeletePortalOrder("one"); err != nil {
			t.Fatal(err)
		}
		if got := a.store.Get().PortalOrders; len(got) != 1 || got[0].ID != "two" {
			t.Fatalf("orders after deleting one = %+v", got)
		}
		if err := a.ClearPortalOrderHistory(); err != nil {
			t.Fatal(err)
		}
		if got := a.store.Get().PortalOrders; len(got) != 0 {
			t.Fatalf("orders after clearing history = %+v", got)
		}
	}
	a := &App{
		store:    NewConfigStore(Config{Users: []UserConfig{user}, PortalOrders: []PortalOrder{order}}, ""),
		node:     relay.NewNode("node-1", false),
		Sessions: NewSessionManager(),
	}

	if err := a.ReviewPortalOrder(order.ID, "approved"); err != nil {
		t.Fatal(err)
	}
	cfg := a.store.Get()
	if got, want := cfg.Users[0].TrafficLimit, int64(5<<30); got != want {
		t.Fatalf("traffic limit = %d, want %d", got, want)
	}
	parsedExpiry, err := time.ParseInLocation("2006-01-02", expiry, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	wantExpiry := parsedExpiry.AddDate(0, 0, order.DurationDays)
	if got := cfg.Users[0].ExpiryDate; got != wantExpiry.Format("2006-01-02") {
		t.Fatalf("expiry date = %s, want %s", got, wantExpiry.Format("2006-01-02"))
	}
	if got := cfg.PortalOrders[0].Status; got != "approved" {
		t.Fatalf("order status = %s, want approved", got)
	}
	if err := a.ReviewPortalOrder(order.ID, "approved"); err == nil {
		t.Fatal("reviewing an already approved order succeeded")
	}
	if got, want := a.store.Get().Users[0].TrafficLimit, int64(5<<30); got != want {
		t.Fatalf("traffic limit after duplicate review = %d, want %d", got, want)
	}
}
