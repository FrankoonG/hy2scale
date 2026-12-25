package api

import (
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
