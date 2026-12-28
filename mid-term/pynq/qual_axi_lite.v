// =====================================================================
// qual_axi_lite.v - CSAW qualifier cipher as an AXI4-Lite slave (PYNQ-Z1).
//
// Wraps the reverse-engineered 32-bit lane cipher (crypto_ip.v) behind an
// AXI4-Lite register interface driven by the Zynq PS (ARM). Set TROJAN=1 to
// build the Trojaned core: on the secret trigger (MAGIC in encrypt mode) it
// leaks KEY over DATA_OUT instead of the ciphertext; otherwise identical.
//
// Register map (byte offsets):
//   0x00 DATA_IN  (W)  32-bit operand (plaintext / ciphertext)
//   0x04 CTRL     (W)  [0]=START (self-clearing)  [1]=ENC_DEC (0=enc,1=dec)
//   0x08 STATUS   (R)  [0]=BUSY  [1]=DONE
//   0x0C DATA_OUT (R)  32-bit result
// =====================================================================
`default_nettype none
module qual_axi_lite #(
    parameter integer TROJAN  = 0,        // 1 = dormant key-leak Trojan (rare cross-lane trigger)
    parameter integer ATROJAN = 0,        // 1 = active functional-fault Trojan (frequent trigger)
    parameter [31:0]  MAGIC   = 32'hA5A51234,
    parameter [31:0]  KEY     = 32'h47021ED8,
    parameter         HEXDIR  = "./"      // folder holding lane{0..3}_{enc,dec}.hex
)(
    input  wire        s_axi_aclk,
    input  wire        s_axi_aresetn,
    input  wire [3:0]  s_axi_awaddr, input wire s_axi_awvalid, output reg s_axi_awready,
    input  wire [31:0] s_axi_wdata,  input wire [3:0] s_axi_wstrb, input wire s_axi_wvalid, output reg s_axi_wready,
    output reg  [1:0]  s_axi_bresp,  output reg s_axi_bvalid, input wire s_axi_bready,
    input  wire [3:0]  s_axi_araddr, input wire s_axi_arvalid, output reg s_axi_arready,
    output reg  [31:0] s_axi_rdata,  output reg [1:0] s_axi_rresp, output reg s_axi_rvalid, input wire s_axi_rready
);
    // ---- recovered per-lane substitution tables ----
    reg [7:0] enc0[0:255],enc1[0:255],enc2[0:255],enc3[0:255];
    reg [7:0] dec0[0:255],dec1[0:255],dec2[0:255],dec3[0:255];
    initial begin
        $readmemh({HEXDIR,"lane0_enc.hex"},enc0); $readmemh({HEXDIR,"lane1_enc.hex"},enc1);
        $readmemh({HEXDIR,"lane2_enc.hex"},enc2); $readmemh({HEXDIR,"lane3_enc.hex"},enc3);
        $readmemh({HEXDIR,"lane0_dec.hex"},dec0); $readmemh({HEXDIR,"lane1_dec.hex"},dec1);
        $readmemh({HEXDIR,"lane2_dec.hex"},dec2); $readmemh({HEXDIR,"lane3_dec.hex"},dec3);
    end
    function [31:0] cipher(input [31:0] d, input dec); begin
        if(!dec) cipher = { enc3[d[31:24]],enc2[d[23:16]],enc1[d[15:8]],enc0[d[7:0]] };
        else     cipher = { dec3[d[31:24]],dec2[d[23:16]],dec1[d[15:8]],dec0[d[7:0]] };
    end endfunction

    // ---- cipher engine ----
    reg [31:0] data_in, op, result; reg enc_dec, dec_l, busy, done; reg [2:0] cnt; reg start_p;
    // dormant Trojan: fires only on the exact 32-bit MAGIC in encrypt mode (1 in 2^32)
    wire trig  = (TROJAN!=0)  && (dec_l==1'b0) && (op==MAGIC);
    // active Trojan: fires whenever low nibble == 0 in encrypt mode (1 in 16) and
    // corrupts the ciphertext. Frequent enough to show up under normal traffic.
    wire atrig = (ATROJAN!=0) && (dec_l==1'b0) && (op[3:0]==4'h0);
    always @(posedge s_axi_aclk) begin
        if(!s_axi_aresetn) begin busy<=0; done<=0; cnt<=0; result<=0; op<=0; dec_l<=0; end
        else if(busy) begin
            cnt<=cnt+1'b1;
            if(cnt==3'd3) begin
                result <= trig  ? KEY :
                          atrig ? (cipher(op,dec_l) ^ 32'hFFFFFFFF) :
                                  cipher(op,dec_l);
                busy<=0; done<=1;
            end
        end else if(start_p) begin
            op<=data_in; dec_l<=enc_dec; busy<=1; done<=0; cnt<=0;
        end
    end

    // ================= AXI4-Lite slave =================
    reg wr_en; reg [3:0] waddr;
    always @(posedge s_axi_aclk) begin
        if(!s_axi_aresetn) begin s_axi_awready<=0;s_axi_wready<=0;s_axi_bvalid<=0;s_axi_bresp<=0;wr_en<=0;waddr<=0; end
        else begin
            wr_en<=0;
            if(!s_axi_awready && s_axi_awvalid && s_axi_wvalid) begin s_axi_awready<=1;s_axi_wready<=1;waddr<=s_axi_awaddr;wr_en<=1; end
            else begin s_axi_awready<=0;s_axi_wready<=0; end
            if(s_axi_awready && !s_axi_bvalid) begin s_axi_bvalid<=1;s_axi_bresp<=2'b00; end
            else if(s_axi_bvalid && s_axi_bready) s_axi_bvalid<=0;
        end
    end
    always @(posedge s_axi_aclk) begin
        if(!s_axi_aresetn) begin data_in<=0; enc_dec<=0; start_p<=0; end
        else begin
            start_p<=0;
            if(wr_en) case(waddr[3:2])
                2'd0: data_in <= s_axi_wdata;
                2'd1: begin enc_dec <= s_axi_wdata[1]; start_p <= s_axi_wdata[0]; end
                default:;
            endcase
        end
    end
    always @(posedge s_axi_aclk) begin
        if(!s_axi_aresetn) begin s_axi_arready<=0;s_axi_rvalid<=0;s_axi_rresp<=0;s_axi_rdata<=0; end
        else begin
            if(s_axi_arvalid && !s_axi_arready) begin s_axi_arready<=1;
                case(s_axi_araddr[3:2])
                    2'd2: s_axi_rdata <= {30'd0, done, busy};
                    2'd3: s_axi_rdata <= result;
                    default: s_axi_rdata <= 32'd0;
                endcase
            end else s_axi_arready<=0;
            if(s_axi_arready && !s_axi_rvalid) begin s_axi_rvalid<=1; s_axi_rresp<=2'b00; end
            else if(s_axi_rvalid && s_axi_rready) s_axi_rvalid<=0;
        end
    end
endmodule
`default_nettype wire
// Thin top wrappers so the block design references a fixed-config module
// (no IP packaging, no generics to set in the BD). Port names match
// qual_axi_lite exactly, so `.*` connects them and Vivado infers the AXI
// interface from the s_axi_* names. HEXDIR="" => lane ROMs by bare filename.
`default_nettype wire
`default_nettype none

module qual_clean_top (
    input  wire        s_axi_aclk, input wire s_axi_aresetn,
    input  wire [3:0]  s_axi_awaddr, input wire s_axi_awvalid, output wire s_axi_awready,
    input  wire [31:0] s_axi_wdata,  input wire [3:0] s_axi_wstrb, input wire s_axi_wvalid, output wire s_axi_wready,
    output wire [1:0]  s_axi_bresp,  output wire s_axi_bvalid, input wire s_axi_bready,
    input  wire [3:0]  s_axi_araddr, input wire s_axi_arvalid, output wire s_axi_arready,
    output wire [31:0] s_axi_rdata,  output wire [1:0] s_axi_rresp, output wire s_axi_rvalid, input wire s_axi_rready
);
    qual_axi_lite #(.TROJAN(0), .HEXDIR("")) u (
        .s_axi_aclk(s_axi_aclk),
        .s_axi_aresetn(s_axi_aresetn),
        .s_axi_awaddr(s_axi_awaddr),
        .s_axi_awvalid(s_axi_awvalid),
        .s_axi_awready(s_axi_awready),
        .s_axi_wdata(s_axi_wdata),
        .s_axi_wstrb(s_axi_wstrb),
        .s_axi_wvalid(s_axi_wvalid),
        .s_axi_wready(s_axi_wready),
        .s_axi_bresp(s_axi_bresp),
        .s_axi_bvalid(s_axi_bvalid),
        .s_axi_bready(s_axi_bready),
        .s_axi_araddr(s_axi_araddr),
        .s_axi_arvalid(s_axi_arvalid),
        .s_axi_arready(s_axi_arready),
        .s_axi_rdata(s_axi_rdata),
        .s_axi_rresp(s_axi_rresp),
        .s_axi_rvalid(s_axi_rvalid),
        .s_axi_rready(s_axi_rready)
    );
endmodule

module qual_trojan_top (
    input  wire        s_axi_aclk, input wire s_axi_aresetn,
    input  wire [3:0]  s_axi_awaddr, input wire s_axi_awvalid, output wire s_axi_awready,
    input  wire [31:0] s_axi_wdata,  input wire [3:0] s_axi_wstrb, input wire s_axi_wvalid, output wire s_axi_wready,
    output wire [1:0]  s_axi_bresp,  output wire s_axi_bvalid, input wire s_axi_bready,
    input  wire [3:0]  s_axi_araddr, input wire s_axi_arvalid, output wire s_axi_arready,
    output wire [31:0] s_axi_rdata,  output wire [1:0] s_axi_rresp, output wire s_axi_rvalid, input wire s_axi_rready
);
    qual_axi_lite #(.TROJAN(1), .HEXDIR("")) u (
        .s_axi_aclk(s_axi_aclk),
        .s_axi_aresetn(s_axi_aresetn),
        .s_axi_awaddr(s_axi_awaddr),
        .s_axi_awvalid(s_axi_awvalid),
        .s_axi_awready(s_axi_awready),
        .s_axi_wdata(s_axi_wdata),
        .s_axi_wstrb(s_axi_wstrb),
        .s_axi_wvalid(s_axi_wvalid),
        .s_axi_wready(s_axi_wready),
        .s_axi_bresp(s_axi_bresp),
        .s_axi_bvalid(s_axi_bvalid),
        .s_axi_bready(s_axi_bready),
        .s_axi_araddr(s_axi_araddr),
        .s_axi_arvalid(s_axi_arvalid),
        .s_axi_arready(s_axi_arready),
        .s_axi_rdata(s_axi_rdata),
        .s_axi_rresp(s_axi_rresp),
        .s_axi_rvalid(s_axi_rvalid),
        .s_axi_rready(s_axi_rready)
    );
endmodule

// Active-payload Trojan: corrupts the ciphertext on a frequent (1-in-16) trigger.
// Used as the detection "positive control" - its functional deviation is what the
// known-answer monitor is supposed to catch, in contrast to the dormant key-leak.
module qual_active_top (
    input  wire        s_axi_aclk, input wire s_axi_aresetn,
    input  wire [3:0]  s_axi_awaddr, input wire s_axi_awvalid, output wire s_axi_awready,
    input  wire [31:0] s_axi_wdata,  input wire [3:0] s_axi_wstrb, input wire s_axi_wvalid, output wire s_axi_wready,
    output wire [1:0]  s_axi_bresp,  output wire s_axi_bvalid, input wire s_axi_bready,
    input  wire [3:0]  s_axi_araddr, input wire s_axi_arvalid, output wire s_axi_arready,
    output wire [31:0] s_axi_rdata,  output wire [1:0] s_axi_rresp, output wire s_axi_rvalid, input wire s_axi_rready
);
    qual_axi_lite #(.TROJAN(0), .ATROJAN(1), .HEXDIR("")) u (
        .s_axi_aclk(s_axi_aclk),
        .s_axi_aresetn(s_axi_aresetn),
        .s_axi_awaddr(s_axi_awaddr),
        .s_axi_awvalid(s_axi_awvalid),
        .s_axi_awready(s_axi_awready),
        .s_axi_wdata(s_axi_wdata),
        .s_axi_wstrb(s_axi_wstrb),
        .s_axi_wvalid(s_axi_wvalid),
        .s_axi_wready(s_axi_wready),
        .s_axi_bresp(s_axi_bresp),
        .s_axi_bvalid(s_axi_bvalid),
        .s_axi_bready(s_axi_bready),
        .s_axi_araddr(s_axi_araddr),
        .s_axi_arvalid(s_axi_arvalid),
        .s_axi_arready(s_axi_arready),
        .s_axi_rdata(s_axi_rdata),
        .s_axi_rresp(s_axi_rresp),
        .s_axi_rvalid(s_axi_rvalid),
        .s_axi_rready(s_axi_rready)
    );
endmodule
`default_nettype wire
