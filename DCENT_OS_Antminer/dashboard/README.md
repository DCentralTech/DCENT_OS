# DCENT_OS Dashboard

[Support DCENT_OS](https://d-central.tech/fund/)

## Build

Linux is the canonical firmware build host. Production `npm run build` needs
Node/npm and Zopfli-enabled `pigz` (tested with 2.8):

```bash
sudo apt-get install pigz
npm ci
npm run build
```

The build uses four fixed compression workers (`-p 4`) and omits filename/timestamp metadata.
It verifies that the gzip sidecar expands to the exact HTML, then applies the
existing raw/gzip size budgets. No compressor is added to the miner. Missing
`pigz` fails with the installation command; there is no larger silent fallback.
`npm run dev` continues to use Vite without the production compressor.

The authenticated S19k hermetic builder recipe/image binding remains unchanged.
Its `pigz` availability has not been established by this qualification.
`../scripts/docker/Dockerfile.s19k-hermetic-pigz.pending` is a separate successor
recipe, not an admitted image. Using that successor requires a genuinely rebuilt,
inspected image and a new policy binding. The native Linux qualification uses
its separately pinned provider.

## Translations

English is the source language and the only locale currently marked as fully translated. The non-English picker locales currently cover the Settings and Tools strings that flow through `t`; the main dashboard still renders English copy by design, and the picker shows a coverage note for those locales.

Locale files live in `src/i18n/locales/`. Keep every locale key-parity-clean with `en.ts`; run `npm.cmd run i18n:parity` before committing translation edits. For a key-count report, run `npm.cmd run i18n:coverage`. That report is key coverage only, not a claim that the whole UI is localized.

To promote a locale to fully translated:

1. Translate every operator-facing dashboard surface, not only existing `t` keys.
2. Move the locale into `FULLY_TRANSLATED_LOCALES` in `src/i18n/i18n.tsx`.
3. Update `src/i18n/i18n.coverage.test.ts` expectations and keep the picker note absent only for fully translated locales.

`ru` is registered as a hidden English-fallthrough scaffold so existing stored preferences do not crash. Promote it only after real Russian strings are provided.
