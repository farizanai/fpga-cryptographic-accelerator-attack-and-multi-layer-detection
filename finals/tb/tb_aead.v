`timescale 1ns/1ps
module tb_aead;
  reg clk=0,rst=1,start=0,dec=0; reg [127:0] key,nonce; reg [9:0] adlen,msglen;
  wire busy,done,auth_ok;
  ascon_aead dut(.clk(clk),.rst(rst),.start(start),.dec(dec),.key(key),.nonce(nonce),
                 .adlen(adlen),.msglen(msglen),.busy(busy),.done(done),.auth_ok(auth_ok));
  always #5 clk=~clk;
  integer i;
  // golden: key=nonce=00..0f, ad=a0 a1 a2 a3 a4 (5B), pt="The quick brown fox..." (44B)
  reg [7:0] PT [0:43];
  localparam [351:0] CT = 352'hd258533b841e5b9de79508b0cbb76fe7643d76616237f61263d18c4620cbd54335cca6ed05cb2d10fc98f252;
  localparam [127:0] TAG= 128'h9d41c21d93e12b6f9af75c9c454f94c4;
  reg [7:0] msg_str [0:43];
  initial begin
    $readmemh("tb/foxpt.hex", msg_str);
    key=128'h000102030405060708090a0b0c0d0e0f; nonce=128'h000102030405060708090a0b0c0d0e0f;
    // load AD
    dut.adbuf[0]=8'ha0; dut.adbuf[1]=8'ha1; dut.adbuf[2]=8'ha2; dut.adbuf[3]=8'ha3; dut.adbuf[4]=8'ha4;
    for(i=0;i<44;i=i+1) dut.msgbuf[i]=msg_str[i];
    adlen=5; msglen=44; dec=0;
    @(negedge clk); rst=0; @(negedge clk); start=1; @(negedge clk); start=0;
    wait(done); @(negedge clk);
    // check ciphertext
    begin reg ok; reg [351:0] gotct; ok=1; gotct=0;
      for(i=0;i<44;i=i+1) gotct={gotct[343:0],dut.outbuf[i]};
      if (gotct!==CT) begin ok=0; $display("CT  FAIL\n got %x\n exp %x",gotct,CT); end
      if (dut.tagout!==TAG) begin ok=0; $display("TAG FAIL got %x exp %x",dut.tagout,TAG); end
      if (ok) $display("ENCRYPT PASS (ct+tag match golden)");
    end
    // decrypt roundtrip: feed ct back
    for(i=0;i<44;i=i+1) dut.msgbuf[i]=dut.outbuf[i];
    dut.tagin=dut.tagout; dec=1;
    @(negedge clk); start=1; @(negedge clk); start=0; wait(done); @(negedge clk);
    begin reg ok; ok=1;
      for(i=0;i<44;i=i+1) if (dut.outbuf[i]!==msg_str[i]) ok=0;
      if (ok && auth_ok) $display("DECRYPT PASS (plaintext recovered, auth_ok=1)");
      else $display("DECRYPT FAIL auth_ok=%b",auth_ok);
    end
    $finish;
  end
endmodule
