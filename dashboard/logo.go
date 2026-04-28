package dashboard

import "net/http"

// MassoLogoPath is the path to the maSSO logo relative to the process working directory
// (repository root, or /app in the Docker image).
const MassoLogoPath = "docs/assets/masso-logo.png"

// ServeMassoLogo serves the PNG for /masso-logo.png (IdP port) and the dashboard.
func ServeMassoLogo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	http.ServeFile(w, r, MassoLogoPath)
}
