# Zynq SD trials: S15/T15, S17/T17 and S19 families

These signed native SD images are exact-model trials. An SD trial runs from the card and does not install DCENT_OS into NAND. Keep the card inserted while using it. Removing the card after a completed shutdown returns control to the existing internal firmware.

## Match the model and controller

Select the target reported by Toolbox, including the full suffix: S15, T15, S17 Pro, S17+, T17, T17+, T17e, S17e or S19 Pro. S19, T19, S19a and S19+ each require their own exact signed image when supplied in your beta set. Never substitute an S19 Pro image for them. These images require the matching Xilinx/Zynq control board; BeagleBone, Amlogic and CVitek controllers use different formats.

## Prepare and boot the card

Use Toolbox's SD preparation flow and the supplied signed image. Select the removable card by its capacity and device identity; writing an image erases the selected card. Keep the complete image layout. Do not copy only its visible files onto a separately formatted card. Wait for write and readback verification to finish, eject the card, and disconnect miner power before insertion.

Follow the supplied control-board instructions for SD boot selection. Do not guess a jumper or switch position from another controller. Power on, wait for a router lease, and complete the [quickstart](../BETA_QUICKSTART.md). Mining remains off until Start. A signature or successful card write does not establish a successful cold boot on your unit.

## Recovery

Press Stop, wait for shutdown, power off, and remove the card. Restore the original boot selection if you changed it. Preserve the card and diagnostics if boot failed. A trial image does not authorize a NAND install, a stock-firmware update, or controller recovery writes.
