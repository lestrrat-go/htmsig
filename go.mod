module github.com/lestrrat-go/htmsig

go 1.26.12

// Signature verification flaws. Upgrade to v1.0.1 or later.
retract v1.0.0

require (
	github.com/lestrrat-go/blackmagic v1.0.4
	github.com/lestrrat-go/dsig v1.5.0
	github.com/lestrrat-go/option v1.0.1
	github.com/lestrrat-go/sfv v1.0.0
	github.com/stretchr/testify v1.12.1
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect
