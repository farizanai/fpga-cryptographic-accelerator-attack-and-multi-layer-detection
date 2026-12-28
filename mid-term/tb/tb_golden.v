// tb_golden.v - validate the Trojan-free crypto_ip against known vectors
`timescale 1ns/1ps
`default_nettype none
module tb_golden;
    reg SCK=0, RST_N=1, MOSI=0, NORM_CS_N=1, START=0, ENC_DEC=0;
    wire MISO, BUSY, ICE_LED;

    crypto_ip #(.HEXDIR("../model")) dut (
        .SCK(SCK), .RST_N(RST_N), .MOSI(MOSI), .MISO(MISO),
        .NORM_CS_N(NORM_CS_N), .START(START), .ENC_DEC(ENC_DEC),
        .BUSY(BUSY), .ICE_LED(ICE_LED));

    task tick; begin #5 SCK=1; #5 SCK=0; end endtask

    task do_reset; begin
        RST_N=0; NORM_CS_N=1; START=0; MOSI=0; tick; RST_N=1; tick;
    end endtask

    task shift_in(input [31:0] w); integer i; begin
        NORM_CS_N=0;
        for (i=0;i<32;i=i+1) begin MOSI=w[31-i]; tick; end
        NORM_CS_N=1;
    end endtask

    // start + wait for BUSY to drop, then read 32 bits (sample after each edge)
    task run_read(input dec, output [31:0] r); integer i; begin
        ENC_DEC=dec;
        START=1; tick; START=0;              // begin
        for (i=0;i<7;i=i+1) tick;            // process (BUSY high ~4 cycles)
        NORM_CS_N=0; r=0;
        for (i=0;i<32;i=i+1) begin MOSI=0; tick; r={r[30:0],MISO}; end
        NORM_CS_N=1;
    end endtask

    reg [31:0] ct, pt;
    integer errors=0;
    initial begin
        $dumpfile("tb_golden.vcd"); $dumpvars(0,tb_golden);
        do_reset;
        // readback test
        shift_in(32'h59C359C3);
        do_reset;
        // encrypt
        shift_in(32'h59C359C3);
        run_read(1'b0, ct);
        $display("encrypt(59C359C3) = %08x  (expect 9CD84392)", ct);
        if (ct !== 32'h9CD84392) errors=errors+1;
        // decrypt
        do_reset;
        shift_in(32'h9CD84392);
        run_read(1'b1, pt);
        $display("decrypt(9CD84392) = %08x  (expect 59C359C3)", pt);
        if (pt !== 32'h59C359C3) errors=errors+1;

        if (errors==0) $display("GOLDEN RTL: PASS");
        else           $display("GOLDEN RTL: FAIL (%0d errors)", errors);
        $finish;
    end
endmodule
`default_nettype wire
