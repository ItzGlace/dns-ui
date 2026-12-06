// Package version holds build information set by build.sh through -ldflags.
package version

import "os"

var (
	Version = "v0.1.0-dev"
	Commit  = ""
	Built   = ""
)

// Docker reports whether this runs in the DNS-UI Docker image, which sets DNS_UI_DOCKER=1.
// There the image is what gets updated, not the binary, and systemd is not around.
func Docker() bool { return os.Getenv("DNS_UI_DOCKER") == "1" }

// DockerUpdate tells how to update a Docker install.
const DockerUpdate = "this runs in Docker: pull the new image and recreate the container (docker compose pull && docker compose up -d)"
