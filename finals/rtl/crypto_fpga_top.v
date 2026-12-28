// Real-pin top: I2C key loader + Ascon AEAD accelerator core. Clean rebuild.
`default_nettype none
module crypto_fpga_top(
    input  wire ICE_CLK,
    input  wire SPI_SCK, input wire SPI_CS_N, input wire SPI_MOSI, output wire SPI_MISO,
    output wire BUSY,
    inout  wire PERIPH_SDA, output wire PERIPH_SCL,
    output wire ICE_LED, output wire RGB_R, output wire RGB_G, output wire RGB_B
);
    wire [127:0] k_key, k_nonce, k_secret; wire k_loaded; wire [7:0] k_err;
    wire sda_oe, scl_o;
    assign PERIPH_SDA = sda_oe ? 1'b0 : 1'bz;   // open-drain (external pullup)
    assign PERIPH_SCL = scl_o;

    i2c_loader #(.QDIV(25), .PWRCYC(256)) loader(
        .clk(ICE_CLK), .sda_i(PERIPH_SDA), .sda_oe(sda_oe), .scl(scl_o),
        .key_o(k_key), .nonce_o(k_nonce), .secret_o(k_secret),
        .keys_loaded_o(k_loaded), .errcode_o(k_err));

    wire core_busy;
    crypto_top core(
        .ICE_CLK(ICE_CLK), .SPI_SCK(SPI_SCK), .SPI_CS_N(SPI_CS_N), .SPI_MOSI(SPI_MOSI),
        .SPI_MISO(SPI_MISO), .BUSY(core_busy), .ICE_LED(ICE_LED),
        .key_in(k_key), .nonce_eeprom_in(k_nonce), .keys_valid_in(k_loaded));
    assign BUSY = core_busy;
    // RGB active-low: R=error, G=keys-loaded, B=activity
    assign RGB_R = ~(k_err!=8'h00 && k_err!=8'hFE && k_err!=8'hFF);
    assign RGB_G = ~k_loaded;
    assign RGB_B = ~core_busy;
endmodule
`default_nettype wire
