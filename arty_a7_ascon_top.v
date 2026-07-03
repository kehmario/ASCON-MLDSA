// ============================================================================
// arty_a7_ascon_top.v  -  Ascon-AEAD128 over UART for the Digilent Arty A7-100T
//
//   host  --uart_txd_in-->  axis_uart_rx --> ascon_axis_wrapper --> axis_uart_tx
//                                                                       |
//   host  <--uart_rxd_out-----------------------------------------------+
//
// 100 MHz board clock, 115200 baud 8N1 by default. ck_rst is the active-low
// board reset button.
//
// LEDs:
//   led[0] = heartbeat (~1 Hz)        led[1] = operation in progress
//   led[2] = last decrypt authenticated OK   led[3] = UART RX overrun (sticky)
// ============================================================================
`default_nettype none

module arty_a7_ascon_top #(
    parameter integer CLK_HZ = 100_000_000,
    parameter integer BAUD   = 115200
) (
    input  wire       CLK100MHZ,
    input  wire       ck_rst,        // active-low reset button
    input  wire       uart_txd_in,   // host -> FPGA serial (our RX)
    output wire       uart_rxd_out,  // FPGA -> host serial (our TX)
    output wire [3:0] led
);
    // ---- reset synchroniser (assert async, deassert sync) ----
    reg [3:0] rst_sr = 4'b0000;
    wire rst_n_sync = rst_sr[3];
    always @(posedge CLK100MHZ or negedge ck_rst) begin
        if (!ck_rst) rst_sr <= 4'b0000;
        else         rst_sr <= {rst_sr[2:0], 1'b1};
    end
    wire rst_n = rst_n_sync;

    // ---- RX UART -> AXIS ----
    wire [7:0] rx_tdata;
    wire       rx_tvalid;
    wire       rx_tready;
    wire       rx_overrun;

    axis_uart_rx #(.CLK_HZ(CLK_HZ), .BAUD(BAUD)) u_rx (
        .clk(CLK100MHZ), .rst_n(rst_n),
        .rx(uart_txd_in),
        .m_axis_tdata(rx_tdata), .m_axis_tvalid(rx_tvalid), .m_axis_tready(rx_tready),
        .overrun(rx_overrun)
    );

    // ---- AEAD wrapper ----
    wire [7:0] tx_tdata;
    wire       tx_tvalid;
    wire       tx_tready;
    wire       op_busy;

    ascon_axis_wrapper u_ascon (
        .clk(CLK100MHZ), .rst_n(rst_n),
        .s_axis_tdata(rx_tdata), .s_axis_tvalid(rx_tvalid), .s_axis_tready(rx_tready),
        .m_axis_tdata(tx_tdata), .m_axis_tvalid(tx_tvalid), .m_axis_tready(tx_tready),
        .op_busy(op_busy)
    );

    // ---- AXIS -> TX UART ----
    axis_uart_tx #(.CLK_HZ(CLK_HZ), .BAUD(BAUD)) u_tx (
        .clk(CLK100MHZ), .rst_n(rst_n),
        .s_axis_tdata(tx_tdata), .s_axis_tvalid(tx_tvalid), .s_axis_tready(tx_tready),
        .tx(uart_rxd_out)
    );

    // ---- status / LEDs ----
    reg [25:0] hb;
    always @(posedge CLK100MHZ) hb <= hb + 26'd1;

    reg ovr_sticky;
    always @(posedge CLK100MHZ) begin
        if (!rst_n)         ovr_sticky <= 1'b0;
        else if (rx_overrun) ovr_sticky <= 1'b1;
    end

    assign led[0] = hb[25];
    assign led[1] = op_busy;
    assign led[2] = 1'b0;          // (reserved; auth status not latched to LED)
    assign led[3] = ovr_sticky;
endmodule

`default_nettype wire
