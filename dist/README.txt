MultiNet Local 0.1.0 — built binaries (Linux amd64, Debian/Ubuntu)

multinetd                        daemon (loopback API, web UI, download engine, SOCKS5/HTTP proxy)
multinetctl                      command-line client
multinet-local_0.1.0_amd64.deb   the same two files plus a per-user systemd unit and a desktop entry
SHA256SUMS                       hashes of the three files above

Install the package (needs root once):   sudo apt install ./multinet-local_0.1.0_amd64.deb
Start it as your own user:               systemctl --user enable --now multinet-local
Or run the binaries without installing:  ./multinetd &   then   ./multinetctl status

Needs libssl3 (present on Debian 12+ / Ubuntu 22.04+). No root is needed at run time.

What was verified on the machine these were built on: 54 unit tests, 7 lab scenarios
(rootless network namespaces, 512 MiB file, link cut / gateway fault / daemon killed,
SHA-256 checked), live checks on one real Wi-Fi uplink, and the .deb itself via
scripts/verify-package.sh. NOT verified: anything on Windows (the code only type-checks
there), two real physical uplinks at once, and `apt install`/`dpkg -i` as root.
Start with ../docs/evidence/README.md and ../docs/reports/.
