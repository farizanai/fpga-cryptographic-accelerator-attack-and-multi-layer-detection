`timescale 1ns/1ps
module tb_loader;
  reg clk=0; always #5 clk=~clk;
  wire scl; wire sda; wire sda_oe;
  wire [127:0] key,nonce,secret; wire kl; wire [7:0] ec;
  assign sda = sda_oe ? 1'b0 : 1'bz;   // master open-drain
  pullup(sda);
  i2c_loader #(.QDIV(4), .PWRCYC(8)) ld(.clk(clk),.sda_i(sda),.sda_oe(sda_oe),.scl(scl),
     .key_o(key),.nonce_o(nonce),.secret_o(secret),.keys_loaded_o(kl),.errcode_o(ec));
  i2c_eeprom_model ee(.scl(scl),.sda(sda));
  integer last=-1;
  always @(ld.st) $display("t=%0t st=%0d stage=%0d bc=%0d rcnt=%0d err=%02x",$time,ld.st,ld.stage,ld.bc,ld.rcnt,ld.errcode_o);
  initial begin
    #2000000;
    $write("read mem:"); begin integer q; for(q=0;q<20;q=q+1) $write(" %02x",ld.mem[q]); end $write("\n");
    $display("keys_loaded=%b errcode=%02x",kl,ec);
    $display("key    =%032x",key);
    $display("nonce  =%032x",nonce);
    $display("secret =%032x",secret);
    if(kl && key==128'h000102030405060708090a0b0c0d0e0f && nonce==128'h000102030405060708090a0b0c0d0e0f)
      $display("LOADER PASS"); else $display("LOADER FAIL");
    $finish;
  end
endmodule
