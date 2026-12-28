// =====================================================================
// crypto_axi_lite.v  -  Ascon-128 AEAD accelerator, AXI4-Lite slave front end
// PYNQ-Z1 / Zynq-7020 port of the verified Hackster core.
//
// Same Ascon engine as the iCE40 build (ascon_round.v + the AEAD FSM below),
// but the host interface is AXI4-Lite (driven by the ARM PS) instead of SPI,
// and the key/nonce come from PS-writable registers instead of the I2C EEPROM.
//
// Register / buffer map (byte offsets inside the slave's 4 KB window).
// All regions are byte-addressable; the ARM accesses them as 32-bit words
// with byte strobes.  Byte i of a region occupies the MSB-first position,
// matching the engine's big-endian word convention (byte 0 = most significant).
//   0x000..0x1FF  AD      associated-data input   (write)   512 B BRAM
//   0x200..0x3FF  MSG     plaintext/ciphertext in (write)   512 B BRAM
//   0x400..0x5FF  OUT     result out              (read)    512 B BRAM
//   0x600..0x60F  TAG_IN  tag to verify (decrypt) (write)
//   0x610..0x61F  TAG_OUT tag produced (encrypt)  (read)
//   0x620..0x62F  NONCE   128-bit nonce           (write)
//   0x700..0x70F  KEY     128-bit key             (write-only; PS provisions it)
//   0x710         CFG     [1:0] op: 1=enc, 2=dec             (write)
//   0x714         ADLEN   associated-data length in bytes    (write)
//   0x718         MSGLEN  message length in bytes            (write)
//   0x71C         CTRL    write bit0=1 to START                (write, self-clearing)
//   0x720         STATUS  [0]BUSY [1]DONE [2]AUTH_OK [3]AUTH_FAIL [7]ALIVE (read)
// =====================================================================
`default_nettype none
module crypto_axi_lite #(
    parameter integer ADDR_W = 12          // 4 KB address window
)(
    input  wire                 s_axi_aclk,
    input  wire                 s_axi_aresetn,   // active low
    // ---- AXI4-Lite write address ----
    input  wire [ADDR_W-1:0]    s_axi_awaddr,
    input  wire                 s_axi_awvalid,
    output reg                  s_axi_awready,
    // ---- AXI4-Lite write data ----
    input  wire [31:0]          s_axi_wdata,
    input  wire [3:0]           s_axi_wstrb,
    input  wire                 s_axi_wvalid,
    output reg                  s_axi_wready,
    // ---- AXI4-Lite write response ----
    output reg  [1:0]           s_axi_bresp,
    output reg                  s_axi_bvalid,
    input  wire                 s_axi_bready,
    // ---- AXI4-Lite read address ----
    input  wire [ADDR_W-1:0]    s_axi_araddr,
    input  wire                 s_axi_arvalid,
    output reg                  s_axi_arready,
    // ---- AXI4-Lite read data ----
    output reg  [31:0]          s_axi_rdata,
    output reg  [1:0]           s_axi_rresp,
    output reg                  s_axi_rvalid,
    input  wire                 s_axi_rready,
    output wire                 irq               // pulses/holds while DONE
);
    // ---------------------------------------------------------------
    // Data buffers: 32-bit wide BRAM (128 words = 512 bytes) with byte
    // write-enables.  AXI writes words; the engine reads/writes bytes.
    // ---------------------------------------------------------------
    reg [31:0] mem_ad [0:127];
    reg [31:0] mem_msg[0:127];
    reg [31:0] mem_out[0:127];

    // engine byte read ports (with one-cycle BRAM latency + lane select)
    reg  [8:0] ad_ra, msg_ra;             // byte address from the engine
    reg [31:0] q_ad_w, q_msg_w;
    reg  [1:0] ad_lane_d, msg_lane_d;
    wire [7:0] q_ad  = q_ad_w [ad_lane_d*8  +: 8];
    wire [7:0] q_msg = q_msg_w[msg_lane_d*8 +: 8];

    // engine byte write port into OUT
    reg        out_we; reg [8:0] out_wa; reg [7:0] out_wd;
    // AXI read port of OUT
    reg  [8:0] out_ra; reg [31:0] q_out_w;

    // ---------------------------------------------------------------
    // Control / key registers (PS writable)
    // ---------------------------------------------------------------
    reg [127:0] key_reg, nonce_reg, tagin_reg, reg_tagout;
    reg  [1:0]  cfg_op;
    reg  [9:0]  adlen_reg, msglen_reg;

    // ---------------------------------------------------------------
    // AEAD engine state (identical to the verified iCE40 core)
    // ---------------------------------------------------------------
    localparam [63:0] IV = 64'h80400c0600000000;
    function [7:0] RC(input [3:0] i); case(i)
      0:RC=8'hf0;1:RC=8'he1;2:RC=8'hd2;3:RC=8'hc3;4:RC=8'hb4;5:RC=8'ha5;
      6:RC=8'h96;7:RC=8'h87;8:RC=8'h78;9:RC=8'h69;10:RC=8'h5a;11:RC=8'h4b;default:RC=0;endcase
    endfunction
    reg [319:0] S; wire [319:0] round_out; reg [3:0] rc_idx;
    ascon_round rnd(.sin(S), .rc(RC(rc_idx)), .sout(round_out));

    localparam AI=0, IPERM=2, IKEY=3,
               ADLD=4, ADLD1=5, ADLDB=6, ADABS=7, ADPERM=8, SEP=9,
               MLD=10, MLD1=11, MLDB=12, MPROC=13, MSTOR=14, MPERM=15,
               FKEY=16, FPERM=17, TAG=18, FIN=19;
    reg [4:0] ast;
    reg [9:0] apos; reg [63:0] k0,k1; reg afin; reg [3:0] blen; reg [3:0] li, si;
    reg [63:0] wpad, wraw, dmask, outw;
    reg a_start, a_dec; reg [127:0] a_key, a_nonce; reg [9:0] a_adlen, a_msglen;
    reg busy_r, done_r, authok_r, authfail_r, withhold;

    wire [7:0] status_byte = {1'b1,3'b000,authfail_r,authok_r,done_r,busy_r};
    assign irq = done_r;

    // ---------------------------------------------------------------
    // BRAM read-data registers + engine lane pipeline
    // ---------------------------------------------------------------
    always @(posedge s_axi_aclk) begin
        q_ad_w     <= mem_ad [ad_ra[8:2]];   ad_lane_d  <= ad_ra[1:0];
        q_msg_w    <= mem_msg[msg_ra[8:2]];  msg_lane_d <= msg_ra[1:0];
        q_out_w    <= mem_out[out_ra[8:2]];
        if(out_we) mem_out[out_wa[8:2]][out_wa[1:0]*8 +: 8] <= out_wd;  // engine byte write
    end

    // ===============================================================
    // AEAD engine FSM (verbatim logic from the verified core)
    // ===============================================================
    always @(posedge s_axi_aclk) begin
      if(!s_axi_aresetn) begin
        ast<=AI; busy_r<=0; done_r<=0; authok_r<=0; authfail_r<=0; withhold<=0;
        apos<=0; rc_idx<=0; afin<=0; blen<=0; li<=0; si<=0; a_start<=0; out_we<=0;
      end else begin
        a_start<=1'b0; out_we<=1'b0;
        case(ast)
          AI: if(a_start) begin busy_r<=1; done_r<=0; authok_r<=0; authfail_r<=0;
                 k0<=a_key[127:64]; k1<=a_key[63:0]; S<={IV,a_key,a_nonce}; rc_idx<=0; ast<=IPERM; end
          IPERM: begin S<=round_out; if(rc_idx==11) ast<=IKEY; rc_idx<=rc_idx+1; end
          IKEY: begin S[127:64]<=S[127:64]^k0; S[63:0]<=S[63:0]^k1; apos<=0;
                 ast<=(a_adlen==0)?SEP:ADLD; end
          ADLD: begin blen<=(a_adlen-apos>=8)?4'd8:(a_adlen-apos); afin<=(a_adlen-apos<8);
                      wpad<=0; li<=0; ad_ra<=apos[8:0]; ast<=ADLD1; end
          ADLD1: begin ad_ra<=apos[8:0]+1; ast<=ADLDB; end
          ADLDB: begin
                   wpad <= {wpad[55:0], (li<blen)? q_ad : (li==blen? 8'h80:8'h00)};
                   ad_ra <= apos[8:0] + li + 2;
                   if(li==4'd7) ast<=ADABS;
                   li<=li+1;
                 end
          ADABS: begin S[319:256]<=S[319:256]^wpad; rc_idx<=6; ast<=ADPERM; end
          ADPERM: begin S<=round_out; if(rc_idx==11) begin if(afin) ast<=SEP; else begin apos<=apos+8; ast<=ADLD; end end rc_idx<=rc_idx+1; end
          SEP: begin S[0]<=S[0]^1'b1; apos<=0; ast<=MLD; end
          MLD: begin blen<=(a_msglen-apos>=8)?4'd8:(a_msglen-apos); afin<=(a_msglen-apos<8);
                     wpad<=0; wraw<=0; dmask<=0; li<=0; msg_ra<=apos[8:0]; ast<=MLD1; end
          MLD1: begin msg_ra<=apos[8:0]+1; ast<=MLDB; end
          MLDB: begin
                  wpad  <= {wpad[55:0],  (li<blen)? q_msg : (li==blen? 8'h80:8'h00)};
                  wraw  <= {wraw[55:0],  (li<blen)? q_msg : 8'h00};
                  dmask <= {dmask[55:0], (li<blen)? 8'hFF : 8'h00};
                  msg_ra <= apos[8:0] + li + 2;
                  if(li==4'd7) ast<=MPROC;
                  li<=li+1;
                end
          MPROC: begin
                   if(!a_dec) begin
                     outw <= S[319:256]^wpad; S[319:256]<=S[319:256]^wpad;
                   end else begin
                     outw <= S[319:256]^wraw;
                     if(!afin) S[319:256]<=wraw;
                     else S[319:256]<=((S[319:256] & ~dmask) | wraw) ^ (wpad ^ wraw);
                   end
                   si<=0; ast<=MSTOR;
                 end
          MSTOR: begin
                   if(si<blen) begin out_we<=1; out_wa<=apos[8:0]+si; out_wd<=outw[63:56]; end
                   outw<={outw[55:0],8'h00};
                   if(si==blen-1 || blen==0) ast<=(afin?FKEY:MPERM);
                   si<=si+1;
                 end
          MPERM: begin S<=round_out; if(rc_idx==11) begin apos<=apos+8; ast<=MLD; end rc_idx<=rc_idx+1; end
          FKEY: begin S[255:192]<=S[255:192]^k0; S[191:128]<=S[191:128]^k1; rc_idx<=0; ast<=FPERM; end
          FPERM: begin S<=round_out; if(rc_idx==11) ast<=TAG; rc_idx<=rc_idx+1; end
          TAG: begin
                 reg [127:0] t; t={S[127:64]^k0, S[63:0]^k1};
                 if(a_dec) begin authok_r<=(t==tagin_reg); authfail_r<=(t!=tagin_reg); withhold<=(t!=tagin_reg); end
                 else begin reg_tagout<=t; authok_r<=0; authfail_r<=0; withhold<=0; end
                 ast<=FIN;
               end
          FIN: begin busy_r<=0; done_r<=1; ast<=AI; end
        endcase
        if(ast==MSTOR && (si==blen-1 || blen==0) && !afin) rc_idx<=6;
        if(a_start_pulse) begin   // latched START from the AXI side
          a_dec<=(cfg_op==2'd2); a_adlen<=adlen_reg; a_msglen<=msglen_reg;
          a_key<=key_reg; a_nonce<=nonce_reg; a_start<=1'b1;
        end
      end
    end

    // ===============================================================
    // AXI4-Lite slave  (single outstanding transaction, standard template)
    // ===============================================================
    reg        wr_en;
    reg [ADDR_W-1:0] waddr;
    reg        a_start_pulse;

    // ---- write address / data handshake ----
    always @(posedge s_axi_aclk) begin
      if(!s_axi_aresetn) begin
        s_axi_awready<=0; s_axi_wready<=0; s_axi_bvalid<=0; s_axi_bresp<=0;
        wr_en<=0; waddr<=0;
      end else begin
        wr_en<=0;
        // accept address+data together
        if(!s_axi_awready && s_axi_awvalid && s_axi_wvalid) begin
          s_axi_awready<=1; s_axi_wready<=1; waddr<=s_axi_awaddr; wr_en<=1;
        end else begin
          s_axi_awready<=0; s_axi_wready<=0;
        end
        // write response
        if(s_axi_awready && !s_axi_bvalid) begin s_axi_bvalid<=1; s_axi_bresp<=2'b00; end
        else if(s_axi_bvalid && s_axi_bready) s_axi_bvalid<=0;
      end
    end

    // ---- write decode: registers + byte-addressable regions ----
    integer wl;
    always @(posedge s_axi_aclk) begin
      if(!s_axi_aresetn) begin
        key_reg<=0; nonce_reg<=0; tagin_reg<=0; cfg_op<=0; adlen_reg<=0; msglen_reg<=0;
        a_start_pulse<=0;
      end else begin
        a_start_pulse<=0;
        if(wr_en) begin
          casez(waddr[11:0])
            12'b0000_????_????: for(wl=0;wl<4;wl=wl+1) if(s_axi_wstrb[wl]) mem_ad [{waddr[8:2]}][wl*8+:8]<=s_axi_wdata[wl*8+:8]; // 0x000-0x0FF (AD lo)
            12'b0001_????_????: for(wl=0;wl<4;wl=wl+1) if(s_axi_wstrb[wl]) mem_ad [{waddr[8:2]}][wl*8+:8]<=s_axi_wdata[wl*8+:8]; // 0x100-0x1FF (AD hi)
            12'b0010_????_????: for(wl=0;wl<4;wl=wl+1) if(s_axi_wstrb[wl]) mem_msg[{waddr[8:2]}][wl*8+:8]<=s_axi_wdata[wl*8+:8]; // 0x200 MSG lo
            12'b0011_????_????: for(wl=0;wl<4;wl=wl+1) if(s_axi_wstrb[wl]) mem_msg[{waddr[8:2]}][wl*8+:8]<=s_axi_wdata[wl*8+:8]; // 0x300 MSG hi
            // 0x400-0x5FF OUT is read-only from AXI (engine writes it)
            12'h60?: for(wl=0;wl<4;wl=wl+1) if(s_axi_wstrb[wl]) tagin_reg[127-8*({waddr[3:2],2'b00}+wl) -:8]<=s_axi_wdata[wl*8+:8]; // TAG_IN 0x600-0x60F
            12'h62?: for(wl=0;wl<4;wl=wl+1) if(s_axi_wstrb[wl]) nonce_reg[127-8*({waddr[3:2],2'b00}+wl) -:8]<=s_axi_wdata[wl*8+:8]; // NONCE 0x620-0x62F
            12'h70?: for(wl=0;wl<4;wl=wl+1) if(s_axi_wstrb[wl]) key_reg  [127-8*({waddr[3:2],2'b00}+wl) -:8]<=s_axi_wdata[wl*8+:8]; // KEY 0x700-0x70F
            12'h710: cfg_op     <= s_axi_wdata[1:0];
            12'h714: adlen_reg  <= s_axi_wdata[9:0];
            12'h718: msglen_reg <= s_axi_wdata[9:0];
            12'h71C: a_start_pulse <= s_axi_wdata[0];     // START (self-clearing)
            default: ;
          endcase
        end
      end
    end

    // ---- read channel (multi-cycle to cover BRAM latency on OUT) ----
    localparam R_IDLE=0, R_WAIT=1, R_VALID=2;
    reg [1:0] rst_;
    reg [ADDR_W-1:0] raddr;
    always @(posedge s_axi_aclk) begin
      if(!s_axi_aresetn) begin
        s_axi_arready<=0; s_axi_rvalid<=0; s_axi_rresp<=0; s_axi_rdata<=0; rst_<=R_IDLE; out_ra<=0;
      end else begin
        case(rst_)
          R_IDLE: begin
            s_axi_rvalid<=0;
            if(s_axi_arvalid && !s_axi_arready) begin
              s_axi_arready<=1; raddr<=s_axi_araddr; out_ra<=s_axi_araddr[8:0]; rst_<=R_WAIT;
            end
          end
          R_WAIT: begin               // one cycle for q_out_w / status to settle
            s_axi_arready<=0; rst_<=R_VALID;
          end
          R_VALID: begin
            if(!s_axi_rvalid) s_axi_rvalid<=1;
            s_axi_rresp<=2'b00;
            casez(raddr[11:0])
              12'b0100_????_????,
              12'b0101_????_????: s_axi_rdata <= withhold ? 32'h0 : q_out_w;          // OUT 0x400-0x5FF
              12'h61?: s_axi_rdata <= {
                          reg_tagout[127-8*({raddr[3:2],2'b00}+3) -:8],
                          reg_tagout[127-8*({raddr[3:2],2'b00}+2) -:8],
                          reg_tagout[127-8*({raddr[3:2],2'b00}+1) -:8],
                          reg_tagout[127-8*({raddr[3:2],2'b00}+0) -:8]};              // TAG_OUT
              12'h720: s_axi_rdata <= {24'h0, status_byte};                           // STATUS
              default: s_axi_rdata <= 32'h0;
            endcase
            if(s_axi_rvalid && s_axi_rready) begin s_axi_rvalid<=0; rst_<=R_IDLE; end
          end
        endcase
      end
    end
endmodule
`default_nettype wire
