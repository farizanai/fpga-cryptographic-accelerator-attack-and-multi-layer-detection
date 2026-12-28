// One round of the Ascon permutation (combinational). State = {x0,x1,x2,x3,x4} MSW=x0.
`default_nettype none
module ascon_round(input  wire [319:0] sin, input wire [7:0] rc, output wire [319:0] sout);
    wire [63:0] x0 = sin[319:256], x1 = sin[255:192], x2 = sin[191:128], x3 = sin[127:64], x4 = sin[63:0];
    // round constant into x2
    wire [63:0] a2 = x2 ^ {56'b0, rc};
    // substitution (pre-mix)
    wire [63:0] b0 = x0 ^ x4;
    wire [63:0] b4 = x4 ^ x3;
    wire [63:0] b2 = a2 ^ x1;
    wire [63:0] t0 = b0 ^ (~x1 & b2);
    wire [63:0] t1 = x1 ^ (~b2 & x3);
    wire [63:0] t2 = b2 ^ (~x3 & b4);
    wire [63:0] t3 = x3 ^ (~b4 & b0);
    wire [63:0] t4 = b4 ^ (~b0 & x1);
    // substitution (post-mix)
    wire [63:0] u0 = t0 ^ t4;
    wire [63:0] u1 = t1 ^ t0;
    wire [63:0] u2 = ~t2;
    wire [63:0] u3 = t3 ^ t2;
    wire [63:0] u4 = t4;
    // linear diffusion
    wire [63:0] v0 = u0 ^ {u0[18:0],u0[63:19]} ^ {u0[27:0],u0[63:28]};
    wire [63:0] v1 = u1 ^ {u1[60:0],u1[63:61]} ^ {u1[38:0],u1[63:39]};
    wire [63:0] v2 = u2 ^ {u2[0:0], u2[63:1]}  ^ {u2[5:0], u2[63:6]};
    wire [63:0] v3 = u3 ^ {u3[9:0], u3[63:10]} ^ {u3[16:0],u3[63:17]};
    wire [63:0] v4 = u4 ^ {u4[6:0], u4[63:7]}  ^ {u4[40:0],u4[63:41]};
    assign sout = {v0,v1,v2,v3,v4};
endmodule
`default_nettype wire
