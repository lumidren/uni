# Fonts

These two families are bundled so the console looks the same offline and in print,
with no request to any font CDN.

| File | Family | Licence | Source |
|------|--------|---------|--------|
| `inter.woff2`, `inter-italic.woff2` | Inter (variable) | SIL Open Font License 1.1 | github.com/rsms/inter |
| `jetbrains-mono.woff2` | JetBrains Mono (variable) | SIL Open Font License 1.1 | github.com/JetBrains/JetBrainsMono |

Both licences permit bundling and redistribution. The woff2 files are the Latin
subset from the Fontsource build, served by `mobius/api/server.py` with a long cache header.
