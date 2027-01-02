package app

// GeoIPConfig is the `geoip` block of the config: which of the automatic
// databases (internal/geoip, AutoIDs) are on; none by default.
type GeoIPConfig struct {
	// Mode: "auto" while some are on, else "manual". Without Auto (a config
	// of before the list) "auto" means all of them.
	Mode string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	Auto []string `yaml:"auto,omitempty" json:"auto,omitempty"`
}

// NewGeoIPConfig is the block for the automatic databases ids.
func NewGeoIPConfig(ids []string) *GeoIPConfig {
	if len(ids) == 0 {
		return &GeoIPConfig{Mode: "manual"}
	}
	return &GeoIPConfig{Mode: "auto", Auto: ids}
}

// GeoIPAuto lists the automatic databases that are on; all is every one.
func (c Config) GeoIPAuto(all []string) []string {
	if c.GeoIPMode() != "auto" {
		return nil
	}
	if len(c.GeoIP.Auto) == 0 {
		return all
	}
	return c.GeoIP.Auto
}

// GeoIPMode is the configured mode ("manual" when unset).
func (c Config) GeoIPMode() string {
	if c.GeoIP != nil && c.GeoIP.Mode == "auto" {
		return "auto"
	}
	return "manual"
}
