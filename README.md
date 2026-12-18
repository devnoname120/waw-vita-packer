# WAW Zombies PS Vita Data Packer

Browser tool that turns your own *Call of Duty: World at War Zombies* iOS IPAs into a single
`kiwi.app.psarc` for the PS Vita port. No command line needed.

**Use it:** https://devnoname120.github.io/waw-vita-packer/

- Base game (required): iPhone v1.5.0 (`com.activision.callofduty`), decrypted.
- HD graphics (optional, recommended): iPad HD v1.5.0 (`com.activision.kiwipad`).

All processing runs locally in your browser (Python via Pyodide/WebAssembly). Your IPAs are never
uploaded. This repository contains no game assets.

Copy the resulting `kiwi.app.psarc` to `ux0:data/waw/kiwi.app.psarc` on the Vita and launch the game.
