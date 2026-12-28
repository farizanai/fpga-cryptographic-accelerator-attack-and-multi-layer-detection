`timescale 1ns/1ps
module tb_axi;
  localparam AW=12;
  reg aclk=0, arstn=0; always #5 aclk=~aclk;
  reg [AW-1:0] awaddr; reg awvalid; wire awready;
  reg [31:0] wdata; reg [3:0] wstrb; reg wvalid; wire wready;
  wire [1:0] bresp; wire bvalid; reg bready;
  reg [AW-1:0] araddr; reg arvalid; wire arready;
  wire [31:0] rdata; wire [1:0] rresp; wire rvalid; reg rready;
  wire irq;
  crypto_axi_lite dut(.s_axi_aclk(aclk),.s_axi_aresetn(arstn),
    .s_axi_awaddr(awaddr),.s_axi_awvalid(awvalid),.s_axi_awready(awready),
    .s_axi_wdata(wdata),.s_axi_wstrb(wstrb),.s_axi_wvalid(wvalid),.s_axi_wready(wready),
    .s_axi_bresp(bresp),.s_axi_bvalid(bvalid),.s_axi_bready(bready),
    .s_axi_araddr(araddr),.s_axi_arvalid(arvalid),.s_axi_arready(arready),
    .s_axi_rdata(rdata),.s_axi_rresp(rresp),.s_axi_rvalid(rvalid),.s_axi_rready(rready),.irq(irq));

  task axiw(input [AW-1:0] a, input [31:0] d, input [3:0] s); begin
    @(posedge aclk); awaddr<=a; wdata<=d; wstrb<=s; awvalid<=1; wvalid<=1; bready<=1;
    wait(awready && wready); @(posedge aclk); awvalid<=0; wvalid<=0;
    wait(bvalid); @(posedge aclk); bready<=1; @(posedge aclk); bready<=0;
  end endtask
  task axir(input [AW-1:0] a, output [31:0] d); begin
    @(posedge aclk); araddr<=a; arvalid<=1; rready<=1;
    wait(arready); @(posedge aclk); arvalid<=0;
    wait(rvalid); d=rdata; @(posedge aclk);
  end endtask

  // write a byte array (big-endian byte i at region+i) as words with strobes
  reg [7:0] MSG[0:43]; reg [7:0] AD[0:4]; reg [7:0] NON[0:15]; reg [7:0] KEY[0:15];
  reg [7:0] OUTB[0:43]; reg [7:0] TAGB[0:15]; reg [7:0] PT[0:43];
  task wr_region(input [AW-1:0] base, input integer n, input integer which); // which:0=AD,1=MSG,2=NON,3=KEY,4=TAGIN
    integer i,l; reg [31:0] w; reg [3:0] s; begin
      i=0;
      while(i<n) begin
        w=0; s=0;
        for(l=0;l<4;l=l+1) if(i+l<n) begin
          case(which)
            0: w[l*8+:8]=AD[i+l];
            1: w[l*8+:8]=MSG[i+l];
            2: w[l*8+:8]=NON[i+l];
            3: w[l*8+:8]=KEY[i+l];
            4: w[l*8+:8]=TAGB[i+l];
          endcase
          s[l]=1;
        end
        axiw(base+i, w, s);
        i=i+4;
      end
    end endtask
  task rd_region(input [AW-1:0] base, input integer n, input integer which); // 0=OUT,1=TAG
    integer i,l; reg [31:0] w; begin
      i=0;
      while(i<n) begin
        axir(base+i, w);
        for(l=0;l<4;l=l+1) if(i+l<n) begin
          if(which==0) OUTB[i+l]=w[l*8+:8]; else TAGB[i+l]=w[l*8+:8];
        end
        i=i+4;
      end
    end endtask

  integer j; reg [31:0] st;
  reg [8*44-1:0] gct = 352'hd258533b841e5b9de79508b0cbb76fe7643d76616237f61263d18c4620cbd54335cca6ed05cb2d10fc98f252;
  reg [127:0] gtag = 128'h9d41c21d93e12b6f9af75c9c454f94c4;

  initial begin
    awvalid=0; wvalid=0; bready=0; arvalid=0; rready=0;
    for(j=0;j<16;j=j+1) begin NON[j]=j; KEY[j]=j; end
    AD[0]=8'ha0;AD[1]=8'ha1;AD[2]=8'ha2;AD[3]=8'ha3;AD[4]=8'ha4;
    $readmemh("tb/foxpt.hex", MSG); $readmemh("tb/foxpt.hex", PT);
    repeat(4) @(posedge aclk); arstn<=1; repeat(2) @(posedge aclk);

    // ---------- ENCRYPT ----------
    wr_region(12'h700,16,3);          // KEY
    wr_region(12'h620,16,2);          // NONCE
    wr_region(12'h000,5,0);           // AD
    wr_region(12'h200,44,1);          // MSG
    axiw(12'h710,32'd1,4'hF);         // CFG enc
    axiw(12'h714,32'd5,4'hF);         // ADLEN
    axiw(12'h718,32'd44,4'hF);        // MSGLEN
    axiw(12'h71C,32'd1,4'hF);         // START
    st=1; while(st[0]) axir(12'h720,st);
    rd_region(12'h400,44,0); rd_region(12'h610,16,1);
    begin integer bad; bad=0;
      for(j=0;j<44;j=j+1) if(OUTB[j]!==gct[(43-j)*8+:8]) bad=bad+1;
      for(j=0;j<16;j=j+1) if(TAGB[j]!==gtag[(15-j)*8+:8]) bad=bad+1;
      $write("CT ="); for(j=0;j<44;j=j+1) $write("%02x",OUTB[j]); $write("\n");
      $write("TAG="); for(j=0;j<16;j=j+1) $write("%02x",TAGB[j]); $write("\n");
      if(bad==0) $display("ENCRYPT PASS (matches golden)"); else $display("ENCRYPT FAIL: %0d",bad);
    end

    // ---------- DECRYPT ----------
    wr_region(12'h620,16,2);
    wr_region(12'h000,5,0);
    for(j=0;j<44;j=j+1) MSG[j]=OUTB[j];  wr_region(12'h200,44,1);  // MSG=CT
    wr_region(12'h600,16,4);             // TAG_IN = produced tag
    axiw(12'h710,32'd2,4'hF); axiw(12'h714,32'd5,4'hF); axiw(12'h718,32'd44,4'hF); axiw(12'h71C,32'd1,4'hF);
    st=1; while(st[0]) axir(12'h720,st);
    $display("dec STATUS=%02x authok=%b authfail=%b",st[7:0],st[2],st[3]);
    rd_region(12'h400,44,0);
    begin integer bad; bad=0; for(j=0;j<44;j=j+1) if(OUTB[j]!==PT[j]) bad=bad+1;
      if(bad==0 && st[2]) $display("DECRYPT PASS (recovered msg, AUTH_OK)"); else $display("DECRYPT FAIL: %0d",bad); end

    // ---------- TAMPER ----------
    TAGB[0]=TAGB[0]^8'h01; wr_region(12'h600,16,4);
    axiw(12'h710,32'd2,4'hF); axiw(12'h71C,32'd1,4'hF);
    st=1; while(st[0]) axir(12'h720,st);
    rd_region(12'h400,44,0);
    begin integer nz; nz=0; for(j=0;j<44;j=j+1) if(OUTB[j]!==8'h00) nz=nz+1;
      if(st[3]&&!st[2]&&nz==0) $display("TAMPER PASS (AUTH_FAIL, output withheld)"); else $display("TAMPER FAIL: af=%b ok=%b nz=%0d",st[3],st[2],nz); end
    $finish;
  end
  initial begin #500000 $display("TIMEOUT"); $finish; end
endmodule
