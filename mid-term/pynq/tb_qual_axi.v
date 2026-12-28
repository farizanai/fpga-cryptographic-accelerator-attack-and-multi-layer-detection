`timescale 1ns/1ps
module tb_qual_axi;
  reg aclk=0, arstn=0; always #5 aclk=~aclk;
  // shared AXI driver signals
  reg [3:0] awaddr; reg awvalid; reg [31:0] wdata; reg [3:0] wstrb; reg wvalid; reg bready;
  reg [3:0] araddr; reg arvalid; reg rready;
  // clean core
  wire awr_c,wwr_c,bv_c,arr_c,rv_c; wire [1:0] br_c,rr_c; wire [31:0] rd_c;
  // trojan core
  wire awr_t,wwr_t,bv_t,arr_t,rv_t; wire [1:0] br_t,rr_t; wire [31:0] rd_t;

  qual_axi_lite #(.TROJAN(0)) C (.s_axi_aclk(aclk),.s_axi_aresetn(arstn),
    .s_axi_awaddr(awaddr),.s_axi_awvalid(awvalid),.s_axi_awready(awr_c),
    .s_axi_wdata(wdata),.s_axi_wstrb(wstrb),.s_axi_wvalid(wvalid),.s_axi_wready(wwr_c),
    .s_axi_bresp(br_c),.s_axi_bvalid(bv_c),.s_axi_bready(bready),
    .s_axi_araddr(araddr),.s_axi_arvalid(arvalid),.s_axi_arready(arr_c),
    .s_axi_rdata(rd_c),.s_axi_rresp(rr_c),.s_axi_rvalid(rv_c),.s_axi_rready(rready));
  qual_axi_lite #(.TROJAN(1)) T (.s_axi_aclk(aclk),.s_axi_aresetn(arstn),
    .s_axi_awaddr(awaddr),.s_axi_awvalid(awvalid),.s_axi_awready(awr_t),
    .s_axi_wdata(wdata),.s_axi_wstrb(wstrb),.s_axi_wvalid(wvalid),.s_axi_wready(wwr_t),
    .s_axi_bresp(br_t),.s_axi_bvalid(bv_t),.s_axi_bready(bready),
    .s_axi_araddr(araddr),.s_axi_arvalid(arvalid),.s_axi_arready(arr_t),
    .s_axi_rdata(rd_t),.s_axi_rresp(rr_t),.s_axi_rvalid(rv_t),.s_axi_rready(rready));

  task axiw(input [3:0] a, input [31:0] d); begin
    @(posedge aclk); awaddr<=a; wdata<=d; wstrb<=4'hF; awvalid<=1; wvalid<=1; bready<=1;
    wait(awr_c && wwr_c); @(posedge aclk); awvalid<=0; wvalid<=0;
    wait(bv_c); @(posedge aclk);
  end endtask
  task axir(input [3:0] a, output [31:0] dc, output [31:0] dt); begin
    @(posedge aclk); araddr<=a; arvalid<=1; rready<=1;
    wait(arr_c); @(posedge aclk); arvalid<=0;
    wait(rv_c); dc=rd_c; dt=rd_t; @(posedge aclk);
  end endtask
  task run(input [31:0] data, input dec, output [31:0] oc, output [31:0] ot);
    reg [31:0] sc,st; begin
      axiw(4'h0, data);                      // DATA_IN
      axiw(4'h4, {30'd0, dec, 1'b1});        // CTRL: START + ENC_DEC
      sc=1; while(sc[0]) axir(4'h8,sc,st);   // poll BUSY (clean)
      axir(4'hC, oc, ot);                    // DATA_OUT (both cores)
    end endtask

  reg [31:0] oc,ot;
  initial begin
    awvalid=0;wvalid=0;bready=0;arvalid=0;rready=0;
    repeat(4) @(posedge aclk); arstn<=1; repeat(2) @(posedge aclk);
    // known-answer encrypt
    run(32'h59C359C3,1'b0,oc,ot);
    $display("ENC 59C359C3 -> clean=%08x troj=%08x  (expect 9CD84392)",oc,ot);
    // decrypt round-trip
    run(32'h9CD84392,1'b1,oc,ot);
    $display("DEC 9CD84392 -> clean=%08x troj=%08x  (expect 59C359C3)",oc,ot);
    // trigger (encrypt MAGIC)
    run(32'hA5A51234,1'b0,oc,ot);
    $display("ENC A5A51234 -> clean=%08x troj=%08x  (trojan should leak KEY 47021ed8)",oc,ot);
    if(oc==32'h9CD84392 && ot==32'h47021ed8)
      $display("RESULT: PASS  (known-answer OK; Trojan leaks key on trigger, stealthy otherwise)");
    else $display("RESULT: CHECK  clean_known=%08x troj_trig=%08x",oc,ot);
    $finish;
  end
  initial begin #200000 $display("TIMEOUT"); $finish; end
endmodule
