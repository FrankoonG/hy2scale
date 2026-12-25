package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/FrankoonG/hy2scale/internal/app"
)

func TestValidatePortalPackage(t *testing.T) {
	tests := []struct {
		name    string
		pkg     app.PortalPackage
		wantErr bool
	}{
		{
			name: "valid package",
			pkg: app.PortalPackage{
				Name: "Monthly", TrafficBytes: 100 * portalGiB, DurationDays: 30,
				PriceMinor: 1250, Currency: "USD", Active: true,
			},
		},
		{
			name: "fractional gigabyte",
			pkg: app.PortalPackage{
				Name: "Monthly", TrafficBytes: portalGiB + 1, DurationDays: 30, Currency: "USD",
			},
			wantErr: true,
		},
		{
			name: "invalid currency",
			pkg: app.PortalPackage{
				Name: "Monthly", TrafficBytes: portalGiB, DurationDays: 30, Currency: "US$",
			},
			wantErr: true,
		},
		{
			name: "unlimited data and duration",
			pkg: app.PortalPackage{
				Name: "Unlimited", TrafficUnlimited: true, DurationUnlimited: true,
				BandwidthMode: "unlimited", Currency: "USD",
			},
		},
		{
			name: "limited bandwidth",
			pkg: app.PortalPackage{
				Name: "Capped", TrafficBytes: portalGiB, DurationDays: 30,
				BandwidthMode: "limited", RateUp: 250_000, Currency: "USD",
			},
		},
		{
			name: "limited bandwidth cannot have both directions unlimited",
			pkg: app.PortalPackage{
				Name: "Invalid cap", TrafficBytes: portalGiB, DurationDays: 30,
				BandwidthMode: "limited", Currency: "USD",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePortalPackage(&tt.pkg)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validatePortalPackage() error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}

func TestPortalConnectionFieldsHideServerAddressAndPortsByDefault(t *testing.T) {
	connection := portalConnectionView{
		Server: "203.0.113.10", PortRange: "500/UDP, 4500/UDP", Transport: "UDP",
		Username: "alice", Password: "secret",
	}
	fields := portalConnectionFields(connection, nil)
	encoded, err := json.Marshal(portalConnectionView{Server: connection.Server, PortRange: connection.PortRange, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	output := string(encoded)
	if strings.Contains(output, "203.0.113.10") || strings.Contains(output, "500/UDP") {
		t.Fatalf("server address or ports were exposed by default: %s", output)
	}
	if !strings.Contains(output, "alice") || !strings.Contains(output, "secret") {
		t.Fatalf("configured credentials were not included: %s", output)
	}
}

func TestPortalConnectionFieldsHonorVisibilityAndOverrides(t *testing.T) {
	connection := portalConnectionView{
		Server: "203.0.113.10", Port: 443, Username: "alice",
	}
	fields := portalConnectionFields(connection, map[string]app.PortalGuideFieldConfig{
		"server":   {Enabled: true, Label: "Custom endpoint", Value: "vpn.example.com"},
		"username": {Enabled: false},
	})
	if len(fields) != 1 || fields[0].Key != "server" ||
		fields[0].Label != "Custom endpoint" || fields[0].Value != "vpn.example.com" {
		t.Fatalf("connection fields = %+v, want only customized server field", fields)
	}
}

func TestFormatPortalPrice(t *testing.T) {
	tests := []struct {
		name     string
		minor    int64
		currency string
		want     string
	}{
		{name: "whole rial amount", minor: 15_000_000, currency: "IRR", want: "IRR 150,000"},
		{name: "whole toman amount", minor: 15_000_000, currency: "IRT", want: "IRT 150,000"},
		{name: "fractional dollar amount", minor: 15_000, currency: "USD", want: "USD 1,500.00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatPortalPrice(tt.minor, tt.currency); got != tt.want {
				t.Fatalf("formatPortalPrice() = %q, want %q", got, tt.want)
			}
		})
	}
}
