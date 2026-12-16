# S19j Pro with a BeagleBone controller

Choose the exact `am3-bb-s19jpro` package only after Toolbox identifies a BeagleBone S19j Pro. The package is an SD payload archive, not a raw SD-card image or a stock-web-interface update.

## Prepare the supplied boot media

Use the BeagleBone route in Toolbox and its specified boot media. Preview the package and follow the staging instructions for that route. Do not write the payload tar directly to a card with a raw-image writer. Keep a backup and the original boot media, and verify the staged files before ejecting the card.

## Start and recover

Power off before changing the card or boot selection. Boot the prepared media and follow the [quickstart](../BETA_QUICKSTART.md). Keep mining stopped if board identity, power-supply communication or cooling checks fail. After a completed Stop, power off and restore the original media and boot selection to recover. An SD payload does not grant permission to erase or replace the controller's NAND.
