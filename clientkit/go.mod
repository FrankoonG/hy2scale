module github.com/FrankoonG/hy2scale/clientkit

go 1.27.0

require (
	github.com/FrankoonG/hy2scale/core v0.0.0-00010101000000-000000000000
	github.com/apernet/hysteria/core/v2 v2.14.0
	github.com/btcsuite/btcd/btcec/v2 v2.5.1
	go.yaml.in/yaml/v3 v3.0.5
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c
)

require (
	github.com/andybalholm/brotli v1.1.0 // indirect
	github.com/apernet/quic-go v0.65.1-0.20261109005002-2895f039137a // indirect
	github.com/btcsuite/btcd/chainhash/v2 v2.0.0 // indirect
	github.com/decred/dcrd/crypto/blake256 v1.1.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/klauspost/compress v1.18.7 // indirect
	github.com/oschwald/maxminddb-golang/v2 v2.8.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	github.com/stretchr/objx v0.5.3 // indirect
	github.com/stretchr/testify v1.12.1 // indirect
	golang.org/x/exp v0.0.0-20260410095643-746e56fc9e2f // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.15.0 // indirect
)

// The core of this commit; a client requires clientkit and core of one and
// the same commit, and repeats the hysteria replacement in its own go.mod
// (a replace of a dependency does not count there).
replace github.com/FrankoonG/hy2scale/core => ../core

replace github.com/apernet/hysteria/core/v2 => ../third_party/hysteria-core
