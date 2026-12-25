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
