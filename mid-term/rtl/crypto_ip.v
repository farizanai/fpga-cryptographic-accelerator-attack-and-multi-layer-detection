// ============================================================================
//  crypto_ip.v  -  Clean, behavioural RTL of the Hackster iCE40 Cryptographic
//                  IP core, reconstructed by reverse-engineering the provided
//                  ice40_bitstream.bin (CSAW 2026 AI Hardware Attack Challenge).
//
//  This is the GOLDEN (Trojan-free) reference model.  It is byte-exact to the
//  recovered gate-level netlist (verified against the known test vector
//  0x59C359C3 -> 0x9CD84392 and many random vectors through a cycle-accurate
//  simulator of the netlist).
//
//  Recovered cipher structure (see docs/REVERSE_ENGINEERING.md):
//    * 32-bit block, operated on as FOUR INDEPENDENT 8-bit lanes.
//    * There is NO cross-byte diffusion: output byte i depends only on input
//      byte i.  Each lane is therefore a fixed 8-bit bijection (keyed S-box
//      permutation), captured here as a 256-entry ROM per lane.
//    * ENC_DEC selects the forward (encrypt) or inverse (decrypt) table.
//
//  Interface and protocol are per ice40_cryptographic_IP.md:
//    * SCK is the single unified clock for the whole core.
//    * RST_N  : synchronous, active-low reset.
//    * NORM_CS_N low enables the 32-bit shift register (MSB-first).
//    * On NORM_CS_N rising edge the shifted word is the operand.
//    * START pulse begins processing; BUSY is high while processing
//      (datasheet: 4 clock cycles); on BUSY's falling edge the result is
//      parallel-loaded back into the shift register for read-out.
//    * ICE_LED mirrors BUSY.
// ============================================================================
`default_nettype none

module crypto_ip #(
    parameter HEXDIR = "../model"   // directory holding lane{0..3}_{enc,dec}.hex
)(
    input  wire SCK,        // unified system / SPI clock
    input  wire RST_N,      // synchronous active-low reset
    input  wire MOSI,       // serial data in
    output wire MISO,       // serial data out
    input  wire NORM_CS_N,  // active-low chip-select / shift-enable
    input  wire START,      // start processing
    input  wire ENC_DEC,    // 0 = encrypt, 1 = decrypt
    output wire BUSY,       // high while processing
    output wire ICE_LED     // mirrors BUSY
);
    // ---- recovered per-lane substitution tables -----------------------------
    reg [7:0] enc0 [0:255], enc1 [0:255], enc2 [0:255], enc3 [0:255];
    reg [7:0] dec0 [0:255], dec1 [0:255], dec2 [0:255], dec3 [0:255];
    initial begin
        $readmemh({HEXDIR,"/lane0_enc.hex"}, enc0);
        $readmemh({HEXDIR,"/lane1_enc.hex"}, enc1);
        $readmemh({HEXDIR,"/lane2_enc.hex"}, enc2);
        $readmemh({HEXDIR,"/lane3_enc.hex"}, enc3);
        $readmemh({HEXDIR,"/lane0_dec.hex"}, dec0);
        $readmemh({HEXDIR,"/lane1_dec.hex"}, dec1);
        $readmemh({HEXDIR,"/lane2_dec.hex"}, dec2);
        $readmemh({HEXDIR,"/lane3_dec.hex"}, dec3);
    end

    // ---- 32-bit shift register (also holds operand and result) --------------
    reg [31:0] sr;
    reg        miso_r;
    assign MISO = miso_r;

    // ---- processing FSM -----------------------------------------------------
    reg        busy_r;
    reg [2:0]  cnt;
    assign BUSY    = busy_r;
    assign ICE_LED = busy_r;

    // Combinational one-shot cipher of the current shift-register contents.
    // (The 4-cycle BUSY latency below is cosmetic / datasheet-faithful; the
    //  transform itself is a parallel table lookup, exactly as in the HW.)
    function [31:0] cipher;
        input [31:0] d;
        input        dec;
        begin
            if (!dec)
                cipher = { enc3[d[31:24]], enc2[d[23:16]],
                           enc1[d[15:8]],  enc0[d[7:0]] };
            else
                cipher = { dec3[d[31:24]], dec2[d[23:16]],
                           dec1[d[15:8]],  dec0[d[7:0]] };
        end
    endfunction

    always @(posedge SCK) begin
        if (!RST_N) begin
            sr     <= 32'd0;
            miso_r <= 1'b0;
            busy_r <= 1'b0;
            cnt    <= 3'd0;
        end else begin
            if (busy_r) begin
                // processing: hold BUSY for 4 cycles, then parallel-load result
                cnt <= cnt + 3'd1;
                if (cnt == 3'd3) begin
                    sr     <= cipher(sr, ENC_DEC);
                    busy_r <= 1'b0;
                    cnt    <= 3'd0;
                end
            end else if (START) begin
                // begin processing the currently-held 32-bit word
                busy_r <= 1'b1;
                cnt    <= 3'd0;
            end else if (!NORM_CS_N) begin
                // shift MSB-first
                miso_r <= sr[31];
                sr     <= {sr[30:0], MOSI};
            end
        end
    end
endmodule

`default_nettype wire
