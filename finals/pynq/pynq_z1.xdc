## =====================================================================
## PYNQ-Z1 (Zynq-7020, xc7z020clg400-1) constraints for the Ascon AEAD port
##
## IMPORTANT: In the normal Zynq flow the accelerator is driven ENTIRELY by
## the ARM PS over AXI, and its clock/reset come from the PS (FCLK_CLK0 /
## FCLK_RESET0_N) through the block design. In that case this accelerator
## needs NO external pin constraints at all -- the AXI bus, clock and reset
## are internal connections, so this file can be left essentially empty.
##
## The entries below are OPTIONAL: uncomment them only if you route a signal
## (e.g. the DONE interrupt) to a board LED for a visible hardware demo, or
## if you drive the PL from the board's 125 MHz oscillator instead of FCLK.
## =====================================================================

## ---- Optional: 125 MHz board oscillator (only if NOT using PS FCLK) ----
# set_property -dict { PACKAGE_PIN H16  IOSTANDARD LVCMOS33 } [get_ports sysclk]
# create_clock -add -name sys_clk -period 8.00 -waveform {0 4} [get_ports sysclk]

## ---- Optional: user LEDs (LD0..LD3) for a visible status/irq indicator ----
# set_property -dict { PACKAGE_PIN R14  IOSTANDARD LVCMOS33 } [get_ports { led[0] }]
# set_property -dict { PACKAGE_PIN P14  IOSTANDARD LVCMOS33 } [get_ports { led[1] }]
# set_property -dict { PACKAGE_PIN N16  IOSTANDARD LVCMOS33 } [get_ports { led[2] }]
# set_property -dict { PACKAGE_PIN M14  IOSTANDARD LVCMOS33 } [get_ports { led[3] }]

## ---- Timing: the PS FCLK that clocks the AXI slave ----
## Set FCLK_CLK0 in the ZYNQ7 PS IP (recommended 50-100 MHz; the design
## closes timing well above that). Vivado derives the clock from the PS IP,
## so no create_clock is needed here when using FCLK.
