// Ascon-128 AEAD core (encrypt/decrypt), one permutation round per clock.
// Byte buffers are shared with the SPI side in the full design.
`default_nettype none
module ascon_aead(
    input  wire        clk, input wire rst, input wire start, input wire dec,
    input  wire [127:0] key, input wire [127:0] nonce,
    input  wire [9:0]  adlen, input wire [9:0] msglen,
    output reg         busy, output reg done, output reg auth_ok
);
    reg [7:0] adbuf[0:511], msgbuf[0:511], outbuf[0:511];
    reg [127:0] tagout, tagin;
    localparam [63:0] IV = 64'h80400c0600000000;
    function [7:0] RC(input [3:0] i); case(i)
      0:RC=8'hf0;1:RC=8'he1;2:RC=8'hd2;3:RC=8'hc3;4:RC=8'hb4;5:RC=8'ha5;
      6:RC=8'h96;7:RC=8'h87;8:RC=8'h78;9:RC=8'h69;10:RC=8'h5a;11:RC=8'h4b;default:RC=0;endcase
    endfunction
    reg [319:0] S; wire [319:0] round_out; reg [3:0] rc_idx;
    ascon_round rnd(.sin(S), .rc(RC(rc_idx)), .sout(round_out));

    // big-endian word read; pad = 1 appends 0x80 then 0x00 after n bytes (Ascon pad)
    function [63:0] rdw(input integer which, input [9:0] off, input [3:0] n, input pad);
      integer b; reg [7:0] by; begin rdw=0;
        for (b=0;b<8;b=b+1) begin
          if (b<n) by = (which==0)?adbuf[off+b]:msgbuf[off+b];
          else if (b==n && pad) by=8'h80; else by=8'h00;
          rdw = {rdw[55:0], by};
        end end
    endfunction

    localparam IDLE=0,IPERM=1,IKEY=2,ADP=3,ADPERM=4,DSEP=5,MP=6,MPERM=7,FKEY=8,FPERM=9,TAGP=10,FINs=11;
    reg [3:0] st; reg [9:0] pos; reg [63:0] k0,k1; reg isfin; reg [3:0] nby; integer b;
    reg [63:0] nx0, craw, pfull, x0c;

    always @(posedge clk) begin
      if (rst) begin st<=IDLE; busy<=0; done<=0; auth_ok<=0; end
      else begin done<=0; case(st)
        IDLE: if (start) begin busy<=1; auth_ok<=0; k0<=key[127:64]; k1<=key[63:0];
                 S<={IV,key,nonce}; rc_idx<=0; st<=IPERM; end
        IPERM: begin S<=round_out; if(rc_idx==11) st<=IKEY; rc_idx<=rc_idx+1; end
        IKEY:  begin S[127:64]<=S[127:64]^k0; S[63:0]<=S[63:0]^k1; pos<=0; st<=ADP; end
        // associated data
        ADP: if (adlen==0) st<=DSEP; else begin
                nby   <= (adlen-pos>=8)?4'd8:(adlen-pos);
                isfin <= (adlen-pos < 8);
                S[319:256] <= S[319:256] ^ rdw(0,pos,(adlen-pos>=8)?4'd8:(adlen-pos),1'b1);
                rc_idx<=6; st<=ADPERM; end
        ADPERM: begin S<=round_out; if(rc_idx==11) begin
                   if (isfin) st<=DSEP; else begin pos<=pos+8; st<=ADP; end
                end rc_idx<=rc_idx+1; end
        DSEP: begin S[0]<=S[0]^1'b1; pos<=0; st<=MP; end
        // message
        MP: begin
              nby   = (msglen-pos>=8)?4'd8:(msglen-pos);
              isfin = (msglen-pos < 8);
              if (!dec) begin                       // ENCRYPT
                nx0 = S[319:256] ^ rdw(1,pos,nby,1'b1);
                S[319:256] <= nx0;
                for (b=0;b<8;b=b+1) if (b<nby) outbuf[pos+b] <= nx0[8*(7-b) +: 8];
              end else begin                        // DECRYPT
                craw  = rdw(1,pos,nby,1'b0);
                pfull = S[319:256] ^ craw;
                for (b=0;b<8;b=b+1) if (b<nby) outbuf[pos+b] <= pfull[8*(7-b) +: 8];
                if (!isfin) S[319:256] <= craw;
                else begin
                  x0c = S[319:256]; nx0 = x0c;
                  for (b=0;b<8;b=b+1) if (b<nby) nx0[8*(7-b) +: 8] = craw[8*(7-b) +: 8];
                  nx0[8*(7-nby) +: 8] = x0c[8*(7-nby) +: 8] ^ 8'h80;
                  S[319:256] <= nx0;
                end
              end
              if (isfin) st<=FKEY; else begin rc_idx<=6; st<=MPERM; end
            end
        MPERM: begin S<=round_out; if(rc_idx==11) begin pos<=pos+8; st<=MP; end rc_idx<=rc_idx+1; end
        FKEY: begin S[255:192]<=S[255:192]^k0; S[191:128]<=S[191:128]^k1; rc_idx<=0; st<=FPERM; end
        FPERM: begin S<=round_out; if(rc_idx==11) st<=TAGP; rc_idx<=rc_idx+1; end
        TAGP: begin tagout<={S[127:64]^k0,S[63:0]^k1};
                 auth_ok <= dec ? ({S[127:64]^k0,S[63:0]^k1}==tagin):1'b1; st<=FINs; end
        FINs: begin busy<=0; done<=1; st<=IDLE; end
      endcase end
    end
endmodule
`default_nettype wire
