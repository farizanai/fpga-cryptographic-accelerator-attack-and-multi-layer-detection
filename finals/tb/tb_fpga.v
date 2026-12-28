`timescale 1ns/1ps
module tb_fpga;
  reg ICE_CLK=0; always #5 ICE_CLK=~ICE_CLK;   // 100 MHz model clock
  reg SCK=0, CS=1, MOSI=0; wire MISO, BUSY, LED;
  wire SDA; pullup(SDA); wire SCL; wire RR,RG,RB;
  crypto_fpga_top dut(.ICE_CLK(ICE_CLK),.SPI_SCK(SCK),.SPI_CS_N(CS),.SPI_MOSI(MOSI),.SPI_MISO(MISO),
                 .BUSY(BUSY),.PERIPH_SDA(SDA),.PERIPH_SCL(SCL),
                 .ICE_LED(LED),.RGB_R(RR),.RGB_G(RG),.RGB_B(RB));
  i2c_eeprom_model ee(.scl(SCL),.sda(SDA));

  localparam G=40;  // quarter-bit gap in ns (SCK ~ 125 kHz vs 100MHz clk => ~800 clk/bit edge sep)
  task cslo; begin CS=0; #(4*G); end endtask
  task cshi; begin #(4*G); CS=1; #(8*G); end endtask
  task xfer(input [7:0] tb, output [7:0] rb); integer i; begin
    rb=0;
    for(i=7;i>=0;i=i-1) begin
      MOSI=tb[i]; #G; SCK=1; #G; rb={rb[6:0],MISO}; #G; SCK=0; #G;
    end
  end endtask

  reg [7:0] r, sdec, stam; integer j;
  reg [7:0] NONCE[0:15]; reg [7:0] AD[0:4]; reg [7:0] MSG[0:43];
  reg [7:0] OUT[0:43]; reg [7:0] TAG[0:15];
  // golden
  reg [8*44-1:0] gct = 352'hd258533b841e5b9de79508b0cbb76fe7643d76616237f61263d18c4620cbd54335cca6ed05cb2d10fc98f252;
  reg [127:0] gtag = 128'h9d41c21d93e12b6f9af75c9c454f94c4;

  task wr(input [15:0] a, input integer n, input [8*64-1:0] data); integer i; begin
    cslo; xfer(8'h01,r); xfer(a[15:8],r); xfer(a[7:0],r);
    for(i=0;i<n;i=i+1) xfer(data[(n-1-i)*8+:8],r);
    cshi;
  end endtask

  initial begin
    for(j=0;j<16;j=j+1) NONCE[j]=j;              // 00..0f
    AD[0]=8'ha0;AD[1]=8'ha1;AD[2]=8'ha2;AD[3]=8'ha3;AD[4]=8'ha4;
    // fox
    $readmemh("tb/foxpt.hex",MSG);
    #(20*G);
    // wait for key loading (poll STATUS KEYS_LOADED bit4), as fpga_selftest.py does
    for(j=0;j<20000;j=j+1) begin cslo; xfer(8'h00,r); cshi; if(r&8'h10) j=30000; #(2*G); end
    $display("STATUS=%02x (alive=%b keys_loaded=%b)",r,r[7],r[4]);

    // WRITE NONCE_IN 0x620
    cslo; xfer(8'h01,r); xfer(8'h06,r); xfer(8'h20,r); for(j=0;j<16;j=j+1) xfer(NONCE[j],r); cshi;
    // WRITE AD 0x000
    cslo; xfer(8'h01,r); xfer(8'h00,r); xfer(8'h00,r); for(j=0;j<5;j=j+1) xfer(AD[j],r); cshi;
    // WRITE MSG 0x200
    cslo; xfer(8'h01,r); xfer(8'h02,r); xfer(8'h00,r); for(j=0;j<44;j=j+1) xfer(MSG[j],r); cshi;
    // START encrypt, nonce host: cfg=(1<<2)|1=0x05, adlen=5, msglen=44
    cslo; xfer(8'h03,r); xfer(8'h05,r); xfer(8'd5,r); xfer(8'd0,r); xfer(8'd44,r); xfer(8'd0,r); cshi;
    // poll status until !BUSY
    for(j=0;j<2000;j=j+1) begin cslo; xfer(8'h00,r); cshi; if(!(r&8'h01)) j=3000; end
    $display("after enc STATUS=%02x (done=%b)",r,r[1]);
    // READ OUT 0x400, 44  (dummy byte then data at rx[4:])
    cslo; xfer(8'h02,r); xfer(8'h04,r); xfer(8'h00,r); xfer(8'h00,r);
      for(j=0;j<44;j=j+1) begin xfer(8'h00,r); OUT[j]=r; end cshi;
    // READ TAG_OUT 0x610, 16
    cslo; xfer(8'h02,r); xfer(8'h06,r); xfer(8'h10,r); xfer(8'h00,r);
      for(j=0;j<16;j=j+1) begin xfer(8'h00,r); TAG[j]=r; end cshi;

    // compare
    begin integer bad; bad=0;
      for(j=0;j<44;j=j+1) if(OUT[j]!==gct[(43-j)*8+:8]) bad=bad+1;
      for(j=0;j<16;j=j+1) if(TAG[j]!==gtag[(15-j)*8+:8]) bad=bad+1;
      $write("CT ="); for(j=0;j<44;j=j+1) $write("%02x",OUT[j]); $write("\n");
      $write("TAG="); for(j=0;j<16;j=j+1) $write("%02x",TAG[j]); $write("\n");
      if(bad==0) $display("ENCRYPT PASS (matches golden)"); else $display("ENCRYPT FAIL: %0d mismatched bytes",bad);
    end

    // ---------- DECRYPT round-trip (CT,TAG from encrypt) ----------
    cslo; xfer(8'h01,r); xfer(8'h06,r); xfer(8'h20,r); for(j=0;j<16;j=j+1) xfer(NONCE[j],r); cshi; // nonce
    cslo; xfer(8'h01,r); xfer(8'h00,r); xfer(8'h00,r); for(j=0;j<5;j=j+1) xfer(AD[j],r); cshi;      // AD
    cslo; xfer(8'h01,r); xfer(8'h02,r); xfer(8'h00,r); for(j=0;j<44;j=j+1) xfer(OUT[j],r); cshi;     // MSG=CT
    cslo; xfer(8'h01,r); xfer(8'h06,r); xfer(8'h00,r); for(j=0;j<16;j=j+1) xfer(TAG[j],r); cshi;     // TAG_IN 0x600
    cslo; xfer(8'h03,r); xfer(8'h06,r); xfer(8'd5,r); xfer(8'd0,r); xfer(8'd44,r); xfer(8'd0,r); cshi;// START decrypt cfg=0x06
    for(j=0;j<2000;j=j+1) begin cslo; xfer(8'h00,r); cshi; if(!(r&8'h01)) j=3000; end
    sdec=r; $display("after dec STATUS=%02x (auth_ok=%b auth_fail=%b)",sdec,sdec[2],sdec[3]);
    cslo; xfer(8'h02,r); xfer(8'h04,r); xfer(8'h00,r); xfer(8'h00,r);
      for(j=0;j<44;j=j+1) begin xfer(8'h00,r); OUT[j]=r; end cshi;
    begin integer bad; bad=0;
      for(j=0;j<44;j=j+1) if(OUT[j]!==MSG[j]) bad=bad+1;
      $write("PT ="); for(j=0;j<44;j=j+1) $write("%02x",OUT[j]); $write("\n");
      if(bad==0 && sdec[2]) $display("DECRYPT PASS (recovered msg, AUTH_OK)"); else $display("DECRYPT FAIL bad=%0d",bad);
    end

    // ---------- TAMPER: flip tag bit -> AUTH_FAIL, OUT withheld=0 ----------
    cslo; xfer(8'h01,r); xfer(8'h06,r); xfer(8'h00,r);
      xfer(TAG[0]^8'h01,r); for(j=1;j<16;j=j+1) xfer(TAG[j],r); cshi;   // bad TAG_IN
    cslo; xfer(8'h03,r); xfer(8'h06,r); xfer(8'd5,r); xfer(8'd0,r); xfer(8'd44,r); xfer(8'd0,r); cshi;
    for(j=0;j<2000;j=j+1) begin cslo; xfer(8'h00,r); cshi; if(!(r&8'h01)) j=3000; end
    stam=r; $display("after tamper STATUS=%02x (auth_ok=%b auth_fail=%b)",stam,stam[2],stam[3]);
    cslo; xfer(8'h02,r); xfer(8'h04,r); xfer(8'h00,r); xfer(8'h00,r);
      for(j=0;j<44;j=j+1) begin xfer(8'h00,r); OUT[j]=r; end cshi;
    begin integer z; z=0; for(j=0;j<44;j=j+1) if(OUT[j]!==8'h00) z=z+1;
      if(stam[3] && !stam[2] && z==0) $display("TAMPER PASS (AUTH_FAIL, output withheld as zeros)");
      else $display("TAMPER FAIL (authfail=%b authok=%b nonzero=%0d)",stam[3],stam[2],z);
    end
    $finish;
  end
endmodule
