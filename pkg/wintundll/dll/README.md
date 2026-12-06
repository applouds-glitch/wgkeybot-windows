wintun.dll for the architecture being built goes here; `wgkeybot.exe` carries it and
writes it next to itself when it is missing (see `../wintundll.go`).

`release.yml` puts the DLL from the official wintun zip here before `go build`. The DLL
is not committed (`*.dll` is in `.gitignore`). A build made without it works as before:
`wintun.dll` must lie next to `wgkeybot.exe`.
