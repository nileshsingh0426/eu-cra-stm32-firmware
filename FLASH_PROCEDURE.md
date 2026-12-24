# STM32 Secure Boot & Flashing Procedure (EU CRA Annex I)

## 1. Zero-Install Drag-and-Drop Flashing (Nucleo-F401RE)
1. Download `stm32f401re-firmware.bin` from the latest GitHub Release.
2. Connect the **STM32 Nucleo-F401RE** via USB (appears as `NODE_F401RE` drive).
3. Drag and drop `stm32f401re-firmware.bin` onto `NODE_F401RE`.
4. Open a serial terminal on the ST-Link COM port at **115200 baud (8N1)** and type `HELP`.

## 2. Production MCUboot Signing & Option Byte Lock (STM32CubeProgrammer)
```bash
# Build signed MCUboot + App image
west build -b nucleo_f401re --sysbuild app -- -DSB_CONFIG_BOOTLOADER_MCUBOOT=y

# Flash bootloader (0x08000000) and signed application (0x08020000)
STM32_Programmer_CLI -c port=SWD -w build/mcuboot/zephyr/zephyr.bin 0x08000000 -v
STM32_Programmer_CLI -c port=SWD -w build/app/zephyr/zephyr.signed.bin 0x08020000 -v -rst

# Enable Flash Readout Protection (RDP Level 1)
STM32_Programmer_CLI -c port=SWD -ob RDP=0xBB nWRP0=0 nWRP1=0
```
