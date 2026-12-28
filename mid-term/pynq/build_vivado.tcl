# =====================================================================
# build_vivado.tcl  (v3, no IP packaging) - build BOTH qualifier bitstreams
# for the PYNQ-Z1. Run from the Vivado Tcl Console / Tcl Shell:
#     source C:/Users/<you>/Downloads/pynq_qualifier/build_vivado.tcl
# Produces qual_clean.bit/.hwh and qual_trojan.bit/.hwh in this folder.
# Needs in the same folder: qual_axi_lite.v, qual_wrap.v, pynq_z1.xdc, 8x lane*.hex
# =====================================================================
set PART xc7z020clg400-1
set HERE [file normalize [file dirname [info script]]]
catch {close_project -quiet}

proc build {topmod outname} {
    global PART HERE
    set P build_$outname
    create_project $P $HERE/$P -part $PART -force
    set_property source_mgmt_mode All [current_project]
    add_files $HERE/qual_axi_lite.v
    add_files [glob $HERE/lane*.hex]
    set_property file_type {Memory Initialization Files} [get_files *.hex]
    add_files -fileset constrs_1 $HERE/pynq_z1.xdc
    update_compile_order -fileset sources_1

    create_bd_design design_1
    # ---- Zynq PS ----
    create_bd_cell -type ip -vlnv xilinx.com:ip:processing_system7 ps7
    apply_bd_automation -rule xilinx.com:bd_rule:processing_system7 \
        -config {make_external "FIXED_IO, DDR" apply_board_preset "0" Master "Disable" Slave "Disable"} [get_bd_cells ps7]
    set_property -dict [list CONFIG.PCW_USE_M_AXI_GP0 {1} CONFIG.PCW_FPGA0_PERIPHERAL_FREQMHZ {100}] [get_bd_cells ps7]
    # ---- our core as a direct RTL module reference (no IP packaging) ----
    create_bd_cell -type module -reference $topmod qual0
    # auto-wire AXI (adds interconnect + proc-sys-reset, hooks up clock/reset)
    apply_bd_automation -rule xilinx.com:bd_rule:axi4 \
        -config {Master "/ps7/M_AXI_GP0" Clk "Auto"} [get_bd_intf_pins qual0/s_axi]
    assign_bd_address
    regenerate_bd_layout
    save_bd_design
    validate_bd_design

    # ---- wrapper, synth/impl, bitstream ----
    make_wrapper -files [get_files $HERE/$P/$P.srcs/sources_1/bd/design_1/design_1.bd] -top
    add_files -norecurse $HERE/$P/$P.gen/sources_1/bd/design_1/hdl/design_1_wrapper.v
    set_property top design_1_wrapper [current_fileset]
    update_compile_order -fileset sources_1
    launch_runs impl_1 -to_step write_bitstream -jobs 4
    wait_on_run impl_1

    set bit [glob -nocomplain $HERE/$P/$P.runs/impl_1/*.bit]
    set hwh [glob -nocomplain $HERE/$P/$P.gen/sources_1/bd/design_1/hw_handoff/*.hwh]
    if {[llength $bit]} { file copy -force [lindex $bit 0] $HERE/$outname.bit }
    if {[llength $hwh]} { file copy -force [lindex $hwh 0] $HERE/$outname.hwh }
    close_project
    puts "DONE -> $outname.bit / $outname.hwh"
}

build qual_clean_top  qual_clean
build qual_trojan_top qual_trojan
build qual_active_top qual_active
puts "ALL DONE -> qual_clean.* qual_trojan.* qual_active.* in $HERE"
