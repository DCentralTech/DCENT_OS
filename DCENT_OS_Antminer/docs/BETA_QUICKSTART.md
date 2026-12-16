# DCENT_OS beta quickstart

Start here with your miner, its power supply, an Ethernet cable, a computer on the same home network, and the signed beta package supplied for your exact model and control board. A control board is the small computer inside the miner; the model on the case alone does not identify it.

## 1. Prepare the miner

Use the supply voltage printed on the power supply and a circuit suitable for its continuous load. Leave the air inlet and outlet clear. Connect Ethernet to your router. Keep the original firmware backup and the recovery media specified in your [installation guide](INSTALL/README.md).

## 2. Choose and install the matching package

Open DCENT_Toolbox on your computer (`dcent tui` from a terminal opens its interface). Find the miner in your router's connected-device list, or use Toolbox discovery on your own LAN. Its IP address looks like 203.0.113.50. Select that single miner, open Install, and review its detected model, control board, firmware and install method.

Select the supplied signed package. Run the install preview and resolve each reported problem before continuing. Toolbox checks package identity and signatures. A checksum alone does not authenticate a package. For a persistent install, retain the full backup and verified recovery path before approving the write. For an SD trial, follow the exact [family instructions](INSTALL/README.md); the card remains inserted while running DCENT_OS.

Follow the result shown by Toolbox. An upload being accepted does not mean the new firmware is running. Reboot or power-cycle only when that route requests it, then wait for the miner to reappear on your router. Do not interrupt a write.

## 3. Set up the dashboard

Open `http://MINER_IP/` in your browser, replacing MINER_IP with the miner's actual address. Complete the setup wizard: confirm the electrical and cooling settings, choose a password, select your preferred mode, and enter the pool address, worker name and password supplied by your pool. Keep these credentials private. Optional donations start disabled at 0%.

## 4. Start and confirm accepted shares

Fresh installations start with mining off. Review the model, detected boards, temperatures and fan status, then press Start when ready. Open Pools and its shares view. A rising **accepted shares** count means the pool has accepted work; a connection or a hashrate number alone does not. Check your pool's worker page as well. The first share can take time depending on pool difficulty.

## 5. If something is wrong

If the pool never connects, check its address and credentials. If shares are rejected, save the rejection text. If a board, fan or temperature check refuses Start, leave mining stopped and read the displayed reason. Do not bypass a refusal. Use Report Problem in the dashboard to export diagnostics and review them before sharing. See [Help and installation](INSTALL/README.md) for recovery steps. To stop mining, press Stop and wait for shutdown to finish before disconnecting power.

Help is bundled with the dashboard at `http://MINER_IP/#/help`; it works without an external documentation website. You can [support the project](https://d-central.tech/fund/) voluntarily.
