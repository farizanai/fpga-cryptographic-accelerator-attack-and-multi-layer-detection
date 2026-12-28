# =====================================================================
# build_vivado.tcl  -  package the Ascon AXI4-Lite core, build a PYNQ-Z1
# block design (PS + accelerator) and generate the bitstream + .hwh.
#
#   vivado -mode batch -source build_vivado.tcl
#
# Produces  ./ascon_vivado/ascon.runs/impl_1/*.bit  and the .hwh for PYNQ.
# Vivado 2020.2+ recommended. Adjust PART if your board differs.
# =====================================================================
set PART   xc7z020clg400-1
set PROJ   ascon_vivado
set TOP    design_1_wrapper
set SRCS   [list ../rtl/ascon_round.v ./crypto_axi_lite.v]

# ---- 1. project + sources ----
create_project $PROJ ./$PROJ -part $PART -force
add_files $SRCS
add_files -fileset constrs_1 ./pynq_z1.xdc
update_compile_order -fileset sources_1

# ---- 2. package crypto_axi_lite as an AXI4-Lite IP ----
ipx::package_project -root_dir ./$PROJ/ip_crypto -vendor user.org -library user \
    -taxonomy /UserIP -module crypto_axi_lite -import_files
# Vivado infers the S_AXI (AXI4-Lite) interface and the aclk/aresetn
# association from the s_axi_* / s_axi_aclk / s_axi_aresetn port names.
ipx::save_core [ipx::current_core]
set_property ip_repo_paths ./$PROJ/ip_crypto [current_project]
update_ip_catalog -rebuild

# ---- 3. block design: Zynq PS + AXI interconnect + the core ----
create_bd_design design_1
create_bd_cell -type ip -vlnv xilinx.com:ip:processing_system7 ps7
apply_bd_automation -rule xilinx.com:bd_rule:processing_system7 \
    -config {make_external "FIXED_IO, DDR" apply_board_preset "1" Master "Disable" Slave "Disable"} \
    [get_bd_cells ps7]
# enable one GP master + a PL clock (FCLK_CLK0) and reset
set_property -dict [list CONFIG.PCW_USE_M_AXI_GP0 {1} CONFIG.PCW_FPGA0_PERIPHERAL_FREQMHZ {100}] [get_bd_cells ps7]

create_bd_cell -type ip -vlnv user.org:user:crypto_axi_lite:1.0 crypto0

# auto-connect AXI (adds AXI Interconnect + Proc System Reset, wires clocks/resets)
apply_bd_automation -rule xilinx.com:bd_rule:axi4 -config \
    {Master "/ps7/M_AXI_GP0" Clk "Auto"} [get_bd_intf_pins crypto0/s_axi]

# ---- 4. address assignment ----
assign_bd_address
# (the core appears at some base in the GP0 aperture, e.g. 0x43C00000;
#  the PYNQ driver reads it automatically from the .hwh via ip_dict.)

# ---- 5. wrapper, synth, impl, bitstream ----
save_bd_design
make_wrapper -files [get_files ./$PROJ/$PROJ.srcs/sources_1/bd/design_1/design_1.bd] -top
add_files -norecurse ./$PROJ/$PROJ.gen/sources_1/bd/design_1/hdl/design_1_wrapper.v
set_property top design_1_wrapper [current_fileset]
launch_runs impl_1 -to_step write_bitstream -jobs 4
wait_on_run impl_1

# ---- 6. export for PYNQ (copy *.bit and *.hwh next to each other as ascon.*) ----
set bit [glob -nocomplain ./$PROJ/$PROJ.runs/impl_1/*.bit]
set hwh [glob -nocomplain ./$PROJ/$PROJ.gen/sources_1/bd/design_1/hw_handoff/*.hwh]
if {[llength $bit]} { file copy -force [lindex $bit 0] ./ascon.bit }
if {[llength $hwh]} { file copy -force [lindex $hwh 0] ./ascon.hwh }
puts "DONE -> ascon.bit / ascon.hwh (copy both to the board for PYNQ)"
