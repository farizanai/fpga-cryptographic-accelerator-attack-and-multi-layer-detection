// Ascon-128 AEAD accelerator - BRAM buffers + byte-streamed datapath.
// Verified crypto math preserved; buffers map to iCE40 SB_RAM40 (1W/1R each).
`default_nettype none
module crypto_top(
    input  wire ICE_CLK,
    input  wire SPI_SCK, input wire SPI_CS_N, input wire SPI_MOSI, output wire SPI_MISO,
    output wire BUSY, output wire ICE_LED,
    input  wire [127:0] key_in, input wire [127:0] nonce_eeprom_in, input wire keys_valid_in
);
    // ---- SPI synchronizers + edges ----
    reg [2:0] sck_s, cs_s, mo_s;
    initial begin sck_s=0; cs_s=3'b111; mo_s=0; end
    always @(posedge ICE_CLK) begin
        sck_s<={sck_s[1:0],SPI_SCK}; cs_s<={cs_s[1:0],SPI_CS_N}; mo_s<={mo_s[1:0],SPI_MOSI};
    end
    wire sck_rise=(sck_s[2:1]==2'b01), sck_fall=(sck_s[2:1]==2'b10);
    wire cs_act=~cs_s[1], cs_fall=(cs_s[2:1]==2'b10), cs_rise=(cs_s[2:1]==2'b01);
    wire mosi=mo_s[1];

    // ---- BRAM buffers (byte-wide, 1W/1R) ----
    reg [7:0] mem_ad[0:511], mem_msg[0:511], mem_out[0:511];
    reg [7:0] q_ad, q_msg, q_out;
    reg [8:0] ad_ra, msg_ra, out_ra;          // AEAD read addrs (ad/msg), SPI read addr (out)
    reg       spi_we_ad, spi_we_msg;  reg [8:0] spi_wa; reg [7:0] spi_wd;
    reg       out_we; reg [8:0] out_wa; reg [7:0] out_wd;
    always @(posedge ICE_CLK) begin
        if(spi_we_ad)  mem_ad[spi_wa]  <= spi_wd;   q_ad  <= mem_ad[ad_ra];
    end
    always @(posedge ICE_CLK) begin
        if(spi_we_msg) mem_msg[spi_wa] <= spi_wd;   q_msg <= mem_msg[msg_ra];
    end
    always @(posedge ICE_CLK) begin
        if(out_we)     mem_out[out_wa] <= out_wd;   q_out <= mem_out[out_ra];
    end

    // ---- side regs ----
    reg [127:0] reg_tagout, reg_tagin, reg_nonce_host;
    reg withhold;
    reg [127:0] key_reg, nonce_eep; reg keys_loaded;
    always @(posedge ICE_CLK) begin key_reg<=key_in; nonce_eep<=nonce_eeprom_in; keys_loaded<=keys_valid_in; end

    reg busy_r, done_r, authok_r, authfail_r;
    assign BUSY=busy_r; assign ICE_LED=busy_r;
    wire [7:0] status_byte = {1'b1,1'b0,1'b0,keys_loaded,authfail_r,authok_r,done_r,busy_r};

    // ======================= AEAD core =======================
    localparam [63:0] IV=64'h80400c0600000000;
    function [7:0] RC(input [3:0] i); case(i)
      0:RC=8'hf0;1:RC=8'he1;2:RC=8'hd2;3:RC=8'hc3;4:RC=8'hb4;5:RC=8'ha5;
      6:RC=8'h96;7:RC=8'h87;8:RC=8'h78;9:RC=8'h69;10:RC=8'h5a;11:RC=8'h4b;default:RC=0;endcase
    endfunction
    reg [319:0] S; wire [319:0] round_out; reg [3:0] rc_idx;
    ascon_round rnd(.sin(S),.rc(RC(rc_idx)),.sout(round_out));

    localparam AI=0, INIT=1, IPERM=2, IKEY=3,
               ADLD=4, ADLD1=5, ADLDB=6, ADABS=7, ADPERM=8, SEP=9,
               MLD=10, MLD1=11, MLDB=12, MPROC=13, MSTOR=14, MPERM=15,
               FKEY=16, FPERM=17, TAG=18, FIN=19;
    reg [4:0] ast;
    reg [9:0] apos; reg [63:0] k0,k1; reg afin; reg [3:0] blen; reg [3:0] li, si;
    reg [63:0] wpad, wraw, dmask, outw;   // built via fixed 8-bit shifts (no barrel shifters)
    reg a_start,a_dec; reg [127:0] a_key,a_nonce; reg [9:0] a_adlen,a_msglen;

    initial begin
      busy_r=0; done_r=0; authok_r=0; authfail_r=0; withhold=0; keys_loaded=0;
      ast=AI; apos=0; rc_idx=0; afin=0; blen=0; li=0; si=0; wpad=0; wraw=0; dmask=0; outw=0;
      ad_ra=0; msg_ra=0; out_ra=0; out_we=0; out_wa=0; out_wd=0;
      spi_we_ad=0; spi_we_msg=0; spi_wa=0; spi_wd=0; a_start=0; a_dec=0;
      bitc=0; byi=0; cmd=0; addr=0; cfg=0; adlen_r=0; msglen_r=0; stpend=0; reload=0;
      rx_sh=0; tx_sh=0; tx_load=0; reg_tagout=0; reg_tagin=0; reg_nonce_host=0;
    end

    always @(posedge ICE_CLK) begin
      a_start<=1'b0; out_we<=1'b0;
      case(ast)
        AI: if(a_start) begin busy_r<=1; done_r<=0; authok_r<=0; authfail_r<=0;
               k0<=a_key[127:64]; k1<=a_key[63:0]; S<={IV,a_key,a_nonce}; rc_idx<=0; ast<=IPERM; end
        IPERM: begin S<=round_out; if(rc_idx==11) ast<=IKEY; rc_idx<=rc_idx+1; end
        IKEY: begin S[127:64]<=S[127:64]^k0; S[63:0]<=S[63:0]^k1; apos<=0;
               ast<=(a_adlen==0)?SEP:ADLD; end
        // ---- AD block load (shift-built padded word) ----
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
        // ---- MSG block load (padded + raw + data-mask, all shift-built) ----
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
                   outw <= S[319:256]^wraw;                        // plaintext = state ^ ciphertext
                   if(!afin) S[319:256]<=wraw;
                   else S[319:256]<=((S[319:256] & ~dmask) | wraw) ^ (wpad ^ wraw); // final: replace top bytes + pad, bitwise
                 end
                 si<=0; ast<=MSTOR;
               end
        MSTOR: begin
                 if(si<blen) begin out_we<=1; out_wa<=apos[8:0]+si; out_wd<=outw[63:56]; end
                 outw<={outw[55:0],8'h00};
                 if(si==blen-1 || blen==0) ast<=(afin?FKEY:MPERM);
                 si<=si+1;
               end
        MPERM: begin S<=round_out; if(rc_idx==11) begin apos<=apos+8; ast<=MLD; end
                 rc_idx<=rc_idx+1; end
        FKEY: begin S[255:192]<=S[255:192]^k0; S[191:128]<=S[191:128]^k1; rc_idx<=0; ast<=FPERM; end
        FPERM: begin S<=round_out; if(rc_idx==11) ast<=TAG; rc_idx<=rc_idx+1; end
        TAG: begin
               reg [127:0] t; t={S[127:64]^k0,S[63:0]^k1};
               if(a_dec) begin authok_r<=(t==reg_tagin); authfail_r<=(t!=reg_tagin); withhold<=(t!=reg_tagin); end
               else begin reg_tagout<=t; authok_r<=0; authfail_r<=0; withhold<=0; end
               ast<=FIN;
             end
        FIN: begin busy_r<=0; done_r<=1; ast<=AI; end
      endcase
      // MPERM needs rc_idx preset to 6 before first perm step; do it on entry
      if(ast==MSTOR && (si==blen-1 || blen==0) && !afin) rc_idx<=6;
    end

    // ======================= SPI command FSM =======================
    reg [7:0] rx_sh, tx_sh, tx_load; reg [2:0] bitc; reg [9:0] byi; reg [7:0] cmd;
    reg [15:0] addr; reg [7:0] cfg; reg [9:0] adlen_r,msglen_r; reg stpend, reload;
    assign SPI_MISO = cs_act ? tx_sh[7] : 1'b0;

    function [7:0] tagbyte(input [15:0] a);
        tagbyte = reg_tagout[(16'h061f-a)*8 +: 8];
    endfunction

    task hbyte(input [7:0] b, input [9:0] bi); reg [7:0] cc; begin
        cc = (bi==0)? b : cmd;
        // ---- process received byte ----
        if(bi==0) cmd<=b;
        else case(cmd)
          8'h01: begin // WRITE
                   if(bi==1) addr[15:8]<=b;
                   else if(bi==2) addr[7:0]<=b;
                   else begin
                     if(addr<16'h0200) begin spi_we_ad<=1; spi_wa<=addr[8:0]; spi_wd<=b; end
                     else if(addr<16'h0400) begin spi_we_msg<=1; spi_wa<=addr[8:0]; spi_wd<=b; end
                     else if(addr>=16'h0620 && addr<16'h0630) reg_nonce_host[(16'h062f-addr)*8 +:8]<=b;
                     else if(addr>=16'h0600 && addr<16'h0610) reg_tagin[(16'h060f-addr)*8 +:8]<=b;
                     addr<=addr+1;
                   end
                 end
          8'h02: begin // READ
                   if(bi==1) addr[15:8]<=b;
                   else if(bi==2) begin addr[7:0]<=b; out_ra<={addr[8],b}; end
                 end
          8'h03: case(bi) 1:cfg<=b;2:adlen_r[7:0]<=b;3:adlen_r[9:8]<=b[1:0];4:msglen_r[7:0]<=b;5:begin msglen_r[9:8]<=b[1:0]; stpend<=1; end endcase
          default:;
        endcase
        // ---- response for upcoming byte (bi+1) ----
        tx_load <= status_byte;
        case(cc)
          8'h02: if((bi+1)>=4) begin
                    if(addr>=16'h0400 && addr<16'h0600) begin tx_load<=withhold?8'h00:q_out; out_ra<=out_ra+1; end
                    else tx_load<=tagbyte(addr);
                    addr<=addr+1;
                 end
          8'h05: case(bi+1) 1:tx_load<=8'h00;2:tx_load<=8'h01;3:tx_load<=8'h41;4:tx_load<=8'h53;5:tx_load<=8'h43;6:tx_load<=8'h4e; default:tx_load<=status_byte; endcase
          default:;
        endcase
        reload<=1;
    end endtask

    always @(posedge ICE_CLK) begin
        spi_we_ad<=1'b0; spi_we_msg<=1'b0;
        if(cs_fall) begin bitc<=0; byi<=0; tx_sh<=status_byte; reload<=0; end
        else begin
          if(cs_act && sck_rise) begin
              if(bitc==3'd7) begin hbyte({rx_sh[6:0],mosi}, byi); bitc<=0; byi<=byi+1; end
              else begin rx_sh<={rx_sh[6:0],mosi}; bitc<=bitc+1; end
          end
          if(cs_act && sck_fall) begin
              if(reload) begin tx_sh<=tx_load; reload<=0; end
              else tx_sh<={tx_sh[6:0],1'b0};
          end
          if(cs_rise && stpend) begin
              stpend<=0; a_dec<=(cfg[1:0]==2'd2); a_adlen<=adlen_r; a_msglen<=msglen_r; a_key<=key_reg;
              case(cfg[3:2]) 2'd0:a_nonce<=nonce_eep; 2'd1:a_nonce<=reg_nonce_host;
                             2'd2:a_nonce<=nonce_eep^reg_nonce_host; default:a_nonce<=nonce_eep; endcase
              a_start<=1'b1;
          end
        end
    end
endmodule
`default_nettype wire
