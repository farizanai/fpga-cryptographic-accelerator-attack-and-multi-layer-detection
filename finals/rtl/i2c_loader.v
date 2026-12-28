// I2C master that loads the 64-byte key image from EEPROM (addr 0x50) after
// power-up, validates CRC-16/CCITT-FALSE over bytes 0x10-0x3F, and latches
// key/nonce/secret. Open-drain SDA (sda_oe=1 drives 0; =0 releases to pullup).
`default_nettype none
module i2c_loader #(parameter QDIV=25, parameter PWRCYC=64)(
    input  wire clk,
    input  wire sda_i,
    output reg  sda_oe,
    output reg  scl,
    output reg [127:0] key_o, nonce_o, secret_o,
    output reg  keys_loaded_o,
    output reg [7:0] errcode_o
);
    // quarter-bit tick
    reg [15:0] dc; reg tick;
    initial begin dc=0; tick=0; end
    always @(posedge clk) begin tick<=1'b0; if(dc==QDIV-1) begin dc<=0; tick<=1'b1; end else dc<=dc+1; end

    reg [7:0] mem[0:63];
    integer i;

    // CRC-16/CCITT-FALSE, incremental one byte at a time (short comb path)
    reg [15:0] crc_run;
    function [15:0] crc_next(input [15:0] c, input [7:0] by); integer k; reg [15:0] x; begin
        x = c ^ {by,8'h00};
        for(k=0;k<8;k=k+1) x = x[15] ? ((x<<1)^16'h1021) : (x<<1);
        crc_next = x;
    end endfunction

    localparam PWR=0,STARTC=1,WR=2,RDACK=3,RD=4,WRACK=5,RSTART=6,STOPC=7,VAL=8,DONE=9;
    reg [3:0] st, ret;
    reg [1:0] ph; reg [3:0] bc; reg [7:0] shreg; reg [6:0] rcnt; reg ackbit;
    reg [1:0] stage;  // 0=ctrlW done next addr, 1=addr done next rstart, 2=ctrlR done next read
    reg [15:0] pwrc;

    initial begin
        scl=1; sda_oe=0; keys_loaded_o=0; errcode_o=8'hFF;
        st=PWR; ph=0; bc=0; rcnt=0; stage=0; pwrc=0;
        key_o=0; nonce_o=0; secret_o=0; crc_run=16'hFFFF;
    end

    always @(posedge clk) if(tick) begin
      case(st)
        PWR: begin scl<=1; sda_oe<=0; if(pwrc==PWRCYC-1) begin st<=STARTC; ph<=0; end else pwrc<=pwrc+1; end
        // START: sda 1->0 while scl high
        STARTC: case(ph)
            0: begin sda_oe<=0; scl<=1; ph<=1; end
            1: begin scl<=1; ph<=2; end
            2: begin sda_oe<=1; ph<=3; end         // SDA low while SCL high
            3: begin scl<=0; ph<=0; shreg<=8'hA0; bc<=0; st<=WR; ret<=WR; end  // after first start: write ctrl 0xA0
          endcase
        // write 8 bits of shreg
        WR: case(ph)
            0: begin scl<=0; sda_oe<=~shreg[7]; ph<=1; end
            1: begin scl<=1; ph<=2; end
            2: begin scl<=1; ph<=3; end
            3: begin scl<=0; shreg<={shreg[6:0],1'b0}; bc<=bc+1; ph<=0; if(bc==7) begin bc<=0; st<=RDACK; end end
          endcase
        // read slave ACK (0=ack)
        RDACK: case(ph)
            0: begin scl<=0; sda_oe<=0; ph<=1; end
            1: begin scl<=1; ph<=2; end
            2: begin ackbit<=sda_i; scl<=1; ph<=3; end
            3: begin scl<=0; ph<=0;
                 if(ackbit) begin errcode_o<=8'h01; st<=STOPC; ret<=DONE; end  // no-ACK
                 else case(stage)
                   0: begin shreg<=8'h00; stage<=1; st<=WR; end     // send word addr 0x00
                   1: begin stage<=2; st<=RSTART; end                // repeated start
                   2: begin rcnt<=0; st<=RD; end                     // begin reads
                   default: st<=STOPC;
                 endcase
               end
          endcase
        // repeated START
        RSTART: case(ph)
            0: begin sda_oe<=0; scl<=0; ph<=1; end    // release sda, scl low
            1: begin scl<=1; ph<=2; end               // scl high, sda high
            2: begin sda_oe<=1; ph<=3; end            // sda low while scl high
            3: begin scl<=0; ph<=0; shreg<=8'hA1; bc<=0; st<=WR; end  // write ctrl read 0xA1
          endcase
        // read 8 bits into shreg
        RD: case(ph)
            0: begin scl<=0; sda_oe<=0; ph<=1; end
            1: begin scl<=1; ph<=2; end
            2: begin shreg<={shreg[6:0],sda_i}; scl<=1; ph<=3; end
            3: begin scl<=0; bc<=bc+1; ph<=0; if(bc==7) begin bc<=0; mem[rcnt]<=shreg; if(rcnt>=7'd16) crc_run<=crc_next(crc_run,shreg); st<=WRACK; end end
          endcase
        // master ACK (more to read) or NACK (last)
        WRACK: case(ph)
            0: begin scl<=0; sda_oe<=(rcnt==7'd63)?1'b0:1'b1; ph<=1; end  // ACK=drive0; NACK(last)=release
            1: begin scl<=1; ph<=2; end
            2: begin scl<=1; ph<=3; end
            3: begin scl<=0; ph<=0; if(rcnt==7'd63) st<=STOPC; else begin rcnt<=rcnt+1; st<=RD; end end
          endcase
        // STOP: sda 0->1 while scl high
        STOPC: case(ph)
            0: begin sda_oe<=1; scl<=0; ph<=1; end
            1: begin scl<=1; ph<=2; end
            2: begin sda_oe<=0; ph<=3; end     // release -> SDA rises while SCL high
            3: begin scl<=1; ph<=0; st<=(ret==DONE)?DONE:VAL; end
          endcase
        VAL: begin
            if(mem[4]!=8'h01) begin errcode_o<=8'h03; keys_loaded_o<=0; end
            else if(crc_run!={mem[8'h0E],mem[8'h0F]}) begin errcode_o<=8'h04; keys_loaded_o<=0; end
            else begin
              for(i=0;i<16;i=i+1) begin
                key_o[(15-i)*8+:8]   <= mem[8'h10+i];
                nonce_o[(15-i)*8+:8] <= mem[8'h20+i];
                secret_o[(15-i)*8+:8]<= mem[8'h30+i];
              end
              errcode_o<=8'h00; keys_loaded_o<=1;
            end
            st<=DONE;
          end
        DONE: begin scl<=1; sda_oe<=0; end
      endcase
    end
endmodule
`default_nettype wire
