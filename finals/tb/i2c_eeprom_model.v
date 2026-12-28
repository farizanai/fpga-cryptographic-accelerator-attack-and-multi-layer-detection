`timescale 1ns/1ps
// Behavioral I2C EEPROM (addr 0x50, 64B, sequential read). Single-process to
// avoid multi-driver races. All slave SDA changes occur while SCL is low, so a
// SDA edge while SCL is high is unambiguously a master START/STOP.
module i2c_eeprom_model(input wire scl, inout wire sda);
  reg drv=0; assign sda = drv ? 1'b0 : 1'bz;
  reg [7:0] mem[0:63]; initial $readmemh("tb/eeprom_image.hex", mem);

  reg sclq=1, sdaq=1;
  localparam IDLE=0, RX=1, TX=2;
  reg [1:0] st=IDLE;
  reg [3:0] nbit=0;
  reg [7:0] sh=0, txb=0;
  reg [6:0] ptr=0;
  reg role=0;      // RX: 0=control, 1=word address
  reg rw=0;        // 0=write, 1=read
  reg ack=0;       // in ACK bit window
  reg mack=0;      // sampled master ack during TX
  wire b = (sda===1'b0)?1'b0:1'b1;

  always @(scl or sda) begin
    // START / STOP (SDA edge while SCL stable high)
    if(scl && sclq) begin
      if(sdaq && !sda)      begin st<=RX; nbit<=0; role<=0; ack<=0; drv<=0; sh<=0; end // START
      else if(!sdaq && sda) begin st<=IDLE; ack<=0; drv<=0; end                        // STOP
    end
    // SCL rising: sample
    if(scl && !sclq) begin
      if(st==RX && !ack && nbit<8) begin sh<={sh[6:0],b}; nbit<=nbit+1; end
      else if(st==TX && ack)       mack<=b;    // sample master ACK/NACK
    end
    // SCL falling: drive / sequence
    if(!scl && sclq) begin
      if(st==RX) begin
        if(!ack && nbit==8) begin
          if(role==0) begin rw<=sh[0]; drv<=(sh[7:1]==7'h50); end
          else        begin ptr<=sh[6:0]; drv<=1'b1; end
          ack<=1;
        end else if(ack) begin
          drv<=0; ack<=0; nbit<=0; sh<=0;
          if(role==0) begin
            if(rw) begin st<=TX; txb<={mem[ptr][6:0],1'b0}; drv<=~mem[ptr][7]; ptr<=ptr+1; nbit<=1; end
            else role<=1;
          end else role<=0;   // after word-addr ack, await repeated START
        end
      end
      else if(st==TX) begin
        if(!ack && nbit<8) begin drv<=~txb[7]; txb<={txb[6:0],1'b0}; nbit<=nbit+1; end
        else if(!ack && nbit==8) begin drv<=0; ack<=1; end
        else if(ack) begin
          ack<=0; nbit<=0;
          if(!mack) begin txb<={mem[ptr][6:0],1'b0}; drv<=~mem[ptr][7]; ptr<=ptr+1; nbit<=1; end
          else st<=IDLE;
        end
      end
    end
    sclq<=scl; sdaq<=sda;
  end
endmodule
