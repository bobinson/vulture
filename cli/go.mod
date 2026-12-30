module github.com/vulture/cli

go 1.27.0

require (
	github.com/vulture/backend v0.0.0
	golang.org/x/term v0.27.0
)

require (
	github.com/BurntSushi/toml v1.6.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/vulture/backend => ../backend
