`timescale 1ns/1ps
module tb_perm;
    reg [319:0] s; wire [319:0] r; reg [7:0] rc;
    ascon_round u(.sin(s), .rc(rc), .sout(r));
    function [7:0] RC(input [3:0] i);
        case(i) 0:RC=8'hf0;1:RC=8'he1;2:RC=8'hd2;3:RC=8'hc3;4:RC=8'hb4;5:RC=8'ha5;
                6:RC=8'h96;7:RC=8'h87;8:RC=8'h78;9:RC=8'h69;10:RC=8'h5a;11:RC=8'h4b; default:RC=0; endcase
    endfunction
    integer i; reg [319:0] st;
    localparam [319:0] IN   = 320'h0123456789abcdeffedcba987654321000001122334455668877665544332211deadbeefcafebabe;
    localparam [319:0] P12  = 320'hd8adf672ebb5ab76dcd3b4219c16478b259b6b2691909784e98c9466b474ae048de3a95d020d46c2;
    localparam [319:0] P6   = 320'h54cd31d184a0b29791f36868cba4acc83eee24cec53e94e5861a0bc09dbfcf6eb56c6b8b72b76eac;
    initial begin
        // 12-round
        st = IN;
        for (i=0;i<12;i=i+1) begin s=st; rc=RC(i[3:0]); #1; st=r; end
        if (st===P12) $display("P12 PASS"); else $display("P12 FAIL\n got %x\n exp %x", st, P12);
        // 6-round (rounds 6..11)
        st = IN;
        for (i=6;i<12;i=i+1) begin s=st; rc=RC(i[3:0]); #1; st=r; end
        if (st===P6) $display("P6  PASS"); else $display("P6  FAIL\n got %x\n exp %x", st, P6);
        $finish;
    end
endmodule
