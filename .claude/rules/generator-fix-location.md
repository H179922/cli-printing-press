# Bot-wall / UA fixes go in the generator, never per-CLI

Browser-header/UA-profile and TLS-fingerprint impersonation is a recurring **machine-level** need, not a per-printed-CLI patch. When a sniffed/synthetic printed CLI's source flips to a bot-wall (Akamai/Cloudflare 403 to stdlib) or adds auth, fix it in the generator's client template — `internal/generator/templates/client.go.tmpl` — not in a printed CLI's `internal/client`.

The template already has the levers:
- `UseChromeImpersonation` — surf `Impersonate().Chrome()` TLS fingerprint (`browser-chrome*` transports only)
- `UsesBrowserLikeUserAgent` — hardcoded browser UA
- `UsesBrowserManagedUserAgent`

**Why:** putting the UA/header profile in the machine means every printed CLI inherits the fix on reprint; hand-patching one printed CLI's transport doesn't compound and rots on the next reprint. Origin incident: the 2026-06-01 reno-goat/Ferguson break (Akamai 403 + JWT) — see the `ferguson-broke-reno-goat-appliances` memory for the full multi-source fix that landed.

**How to apply:** when a bot-wall bites, extend `client.go.tmpl` (golden + `scripts/verify-generator-output.sh` + `requireGeneratedCompiles` discipline), then reprint the affected CLI — don't patch its generated `internal/client` directly. Probe with the real Go client; curl's TLS stack passing does not prove Go's `http.Client` will pass the same fingerprint check.
