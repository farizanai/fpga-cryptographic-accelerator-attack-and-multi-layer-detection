// Ascon-128 AEAD accelerator - clean rebuild (Stage 3: SPI + buffers + core).
// Key material via direct inputs here; Stage 4 replaces with the I2C EEPROM loader.
`default_nettype none
module crypto_top(
    input  wire ICE_CLK,
    input  wire SPI_SCK, input wire SPI_CS_N, input wire SPI_MOSI, output wire SPI_MISO,
    output wire BUSY, output wire ICE_LED,
    input  wire [127:0] key_in, input wire [127:0] nonce_eeprom_in, input wire keys_valid_in
);
    // ---- SPI synchronizers + edges ----
    reg [2:0] sck_s, cs_s, mo_s;
    always @(posedge ICE_CLK) begin
        sck_s<={sck_s[1:0],SPI_SCK}; cs_s<={cs_s[1:0],SPI_CS_N}; mo_s<={mo_s[1:0],SPI_MOSI};
    end
    wire sck_rise=(sck_s[2:1]==2'b01), sck_fall=(sck_s[2:1]==2'b10);
    wire cs_act=~cs_s[1], cs_fall=(cs_s[2:1]==2'b10), cs_rise=(cs_s[2:1]==2'b01);
    wire mosi=mo_s[1];

    // ---- buffers + regs ----
    reg [7:0] buf_ad[0:511], buf_msg[0:511], buf_out[0:511];
    reg [127:0] reg_tagout, reg_tagin, reg_nonce_host;
    reg withhold;

    // ---- key regs (direct for now) ----
    reg [127:0] key_reg, nonce_eep; reg keys_loaded;
    always @(posedge ICE_CLK) begin key_reg<=key_in; nonce_eep<=nonce_eeprom_in; keys_loaded<=keys_valid_in; end

    // ---- status/busy/done ----
    reg busy_r, done_r, authok_r, authfail_r;
    assign BUSY=busy_r; assign ICE_LED=busy_r;
    wire [7:0] status_byte = {1'b1,1'b0,1'b0,keys_loaded,authfail_r,authok_r,done_r,busy_r};

    // ---- power-on state (iCE40 FF init from bitstream) ----
    initial begin
      busy_r=0; done_r=0; authok_r=0; authfail_r=0; withhold=0; keys_loaded=0;
      ast=0; apos=0; rc_idx=0; afin=0; anby=0; a_start=0; a_dec=0;
      bitc=0; byi=0; cmd=0; addr=0; cfg=0; adlen_r=0; msglen_r=0; stpend=0; reload=0;
      rx_sh=0; tx_sh=0; tx_load=0;
    end
    // ======================= AEAD core (verified logic) =======================
    localparam [63:0] IV=64'h80400c0600000000;
    function [7:0] RC(input [3:0] i); case(i)
      0:RC=8'hf0;1:RC=8'he1;2:RC=8'hd2;3:RC=8'hc3;4:RC=8'hb4;5:RC=8'ha5;
      6:RC=8'h96;7:RC=8'h87;8:RC=8'h78;9:RC=8'h69;10:RC=8'h5a;11:RC=8'h4b;default:RC=0;endcase
    endfunction
    reg [319:0] S; wire [319:0] round_out; reg [3:0] rc_idx;
    ascon_round rnd(.sin(S),.rc(RC(rc_idx)),.sout(round_out));
    function [63:0] rdw(input integer which,input [9:0] off,input [3:0] n,input pad);
      integer b; reg [7:0] by; begin rdw=0;
        for(b=0;b<8;b=b+1) begin
          if(b<n) by=(which==0)?buf_ad[off+b]:buf_msg[off+b];
          else if(b==n&&pad) by=8'h80; else by=8'h00;
          rdw={rdw[55:0],by}; end end
    endfunction
    localparam AI=0,IP=1,IK=2,AD=3,ADP=4,DS=5,MP=6,MPP=7,FK=8,FP=9,TG=10,FN=11;
    reg [3:0] ast; reg [9:0] apos; reg [63:0] k0,k1; reg afin; reg [3:0] anby; integer ab;
    reg [63:0] nx0,craw,pfull,x0c;
    reg a_start,a_dec; reg [127:0] a_key,a_nonce; reg [9:0] a_adlen,a_msglen;
    always @(posedge ICE_CLK) begin
      case(ast)
        AI: if(a_start) begin busy_r<=1; done_r<=0; authok_r<=0; authfail_r<=0;
               k0<=a_key[127:64]; k1<=a_key[63:0]; S<={IV,a_key,a_nonce}; rc_idx<=0; ast<=IP; end
        IP: begin S<=round_out; if(rc_idx==11) ast<=IK; rc_idx<=rc_idx+1; end
        IK: begin S[127:64]<=S[127:64]^k0; S[63:0]<=S[63:0]^k1; apos<=0; ast<=AD; end
        AD: if(a_adlen==0) ast<=DS; else begin
               anby<=(a_adlen-apos>=8)?4'd8:(a_adlen-apos); afin<=(a_adlen-apos<8);
               S[319:256]<=S[319:256]^rdw(0,apos,(a_adlen-apos>=8)?4'd8:(a_adlen-apos),1'b1);
               rc_idx<=6; ast<=ADP; end
        ADP: begin S<=round_out; if(rc_idx==11) begin if(afin) ast<=DS; else begin apos<=apos+8; ast<=AD; end end rc_idx<=rc_idx+1; end
        DS: begin S[0]<=S[0]^1'b1; apos<=0; ast<=MP; end
        MP: begin
              anby=(a_msglen-apos>=8)?4'd8:(a_msglen-apos); afin=(a_msglen-apos<8);
              if(!a_dec) begin
                nx0=S[319:256]^rdw(1,apos,anby,1'b1); S[319:256]<=nx0;
                for(ab=0;ab<8;ab=ab+1) if(ab<anby) buf_out[apos+ab]<=nx0[8*(7-ab)+:8];
              end else begin
                craw=rdw(1,apos,anby,1'b0); pfull=S[319:256]^craw;
                for(ab=0;ab<8;ab=ab+1) if(ab<anby) buf_out[apos+ab]<=pfull[8*(7-ab)+:8];
                if(!afin) S[319:256]<=craw;
                else begin x0c=S[319:256]; nx0=x0c;
                  for(ab=0;ab<8;ab=ab+1) if(ab<anby) nx0[8*(7-ab)+:8]=craw[8*(7-ab)+:8];
                  nx0[8*(7-anby)+:8]=x0c[8*(7-anby)+:8]^8'h80; S[319:256]<=nx0; end
              end
              if(afin) ast<=FK; else begin rc_idx<=6; ast<=MPP; end
            end
        MPP: begin S<=round_out; if(rc_idx==11) begin apos<=apos+8; ast<=MP; end rc_idx<=rc_idx+1; end
        FK: begin S[255:192]<=S[255:192]^k0; S[191:128]<=S[191:128]^k1; rc_idx<=0; ast<=FP; end
        FP: begin S<=round_out; if(rc_idx==11) ast<=TG; rc_idx<=rc_idx+1; end
        TG: begin reg [127:0] t; t={S[127:64]^k0,S[63:0]^k1};
              if(a_dec) begin authok_r<=(t==reg_tagin); authfail_r<=(t!=reg_tagin); withhold<=(t!=reg_tagin); end
              else begin reg_tagout<=t; authok_r<=0; authfail_r<=0; withhold<=0; end
              ast<=FN; end
        FN: begin busy_r<=0; done_r<=1; ast<=AI; end
      endcase
      if(a_start && ast==AI) ; // handled above
    end

    // ======================= SPI command FSM =======================
    reg [7:0] rx_sh, tx_sh, tx_load; reg [2:0] bitc; reg [9:0] byi; reg [7:0] cmd;
    reg [15:0] addr; reg [7:0] cfg; reg [9:0] adlen_r,msglen_r; reg stpend, reload;
    assign SPI_MISO = cs_act ? tx_sh[7] : 1'b0;
    task wbuf(input [15:0] a, input [7:0] d); begin
        if(a<16'h0200) buf_ad[a[8:0]]<=d;
        else if(a<16'h0400) buf_msg[a[8:0]]<=d;
        else if(a>=16'h0620&&a<16'h0630) reg_nonce_host[(16'h062f-a)*8+:8]<=d;
        else if(a>=16'h0600&&a<16'h0610) reg_tagin[(16'h060f-a)*8+:8]<=d;
    end endtask
    function [7:0] rbuf(input [15:0] a); begin
        if(a>=16'h0400&&a<16'h0600) rbuf= withhold?8'h00:buf_out[a[8:0]];
        else if(a>=16'h0610&&a<16'h0620) rbuf=reg_tagout[(16'h061f-a)*8+:8];
        else rbuf=8'h00;
    end endfunction
    task hbyte(input [7:0] b, input [9:0] bi); reg [7:0] cc; begin
        cc = (bi==0)? b : cmd;
        // process received byte
        if(bi==0) cmd<=b;
        else case(cmd)
          8'h01: begin if(bi==1) addr[15:8]<=b; else if(bi==2) addr[7:0]<=b; else begin wbuf(addr,b); addr<=addr+1; end end
          8'h02: begin if(bi==1) addr[15:8]<=b; else if(bi==2) addr[7:0]<=b; end
          8'h03: case(bi) 1:cfg<=b;2:adlen_r[7:0]<=b;3:adlen_r[9:8]<=b[1:0];4:msglen_r[7:0]<=b;5:begin msglen_r[9:8]<=b[1:0]; stpend<=1; end endcase
          default:;
        endcase
        // response for upcoming byte (bi+1)
        tx_load <= status_byte;
        case(cc)
          8'h02: if((bi+1)>=4) begin tx_load<=rbuf(addr); addr<=addr+1; end
          8'h05: case(bi+1) 1:tx_load<=8'h00;2:tx_load<=8'h10;3:tx_load<=8'h41;4:tx_load<=8'h53;5:tx_load<=8'h43;6:tx_load<=8'h4e; default:tx_load<=status_byte; endcase
          default:;
        endcase
        reload<=1;
    end endtask
    always @(posedge ICE_CLK) begin
        a_start<=1'b0;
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
