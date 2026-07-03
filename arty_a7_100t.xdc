# ============================================================================
# arty_a7_100t.xdc  -  constraints for arty_a7_ascon_top on the Arty A7-100T
# Pins taken from the Digilent Arty A7 master XDC. IOSTANDARD LVCMOS33.
# ============================================================================

# ---- 100 MHz system clock ----
set_property -dict { PACKAGE_PIN E3 IOSTANDARD LVCMOS33 } [get_ports { CLK100MHZ }]
create_clock -add -name sys_clk_pin -period 10.00 -waveform {0 5} [get_ports { CLK100MHZ }]

# ---- reset push-button (active low) ----
set_property -dict { PACKAGE_PIN C2 IOSTANDARD LVCMOS33 } [get_ports { ck_rst }]

# ---- USB-UART bridge ----
# uart_txd_in : data from host -> FPGA (FPGA receives)
# uart_rxd_out: data from FPGA -> host (FPGA transmits)
set_property -dict { PACKAGE_PIN A9  IOSTANDARD LVCMOS33 } [get_ports { uart_txd_in }]
set_property -dict { PACKAGE_PIN D10 IOSTANDARD LVCMOS33 } [get_ports { uart_rxd_out }]

# ---- status LEDs ----
set_property -dict { PACKAGE_PIN H5  IOSTANDARD LVCMOS33 } [get_ports { led[0] }]
set_property -dict { PACKAGE_PIN J5  IOSTANDARD LVCMOS33 } [get_ports { led[1] }]
set_property -dict { PACKAGE_PIN T9  IOSTANDARD LVCMOS33 } [get_ports { led[2] }]
set_property -dict { PACKAGE_PIN T10 IOSTANDARD LVCMOS33 } [get_ports { led[3] }]

# ---- treat async UART/reset inputs as false paths into the synchronisers ----
set_false_path -from [get_ports { uart_txd_in }]
set_false_path -from [get_ports { ck_rst }]

# ---- configuration ----
set_property CFGBVS VCCO        [current_design]
set_property CONFIG_VOLTAGE 3.3 [current_design]
set_property BITSTREAM.CONFIG.SPI_BUSWIDTH 4 [current_design]
